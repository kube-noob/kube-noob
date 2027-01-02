"""``kube-noob credentials rotate``: who still has the old value of a Secret, and what breaks when it is revoked (G739).

The change of a Secret breaks nothing. What breaks is the day the old value is revoked, when a program that started
before the change still has it. Kubernetes does not say who that is: the Secret is new, the pods run, and nothing is
red. How a program got the value decides it.

- A variable, or a file mounted with ``subPath``, is what it was when the container started.
- A file in a mounted folder is exchanged by the kubelet within two minutes. Whether the program reads it again is a
  question to the program, and it is asked and not guessed.
- A login for a registry is read when an image is pulled.

- A Secret that is immutable was deleted and made again, and a node keeps the old one while a pod on it uses it.

So the start of each container is held against the time of the change. The values are never read: of a Secret only its
name, the names of its keys and the times are kept. A program that asks the API for the Secret is not seen in a
manifest, and that is said.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from kube_noob import sanitize
from kube_noob.containment import runtime
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
#: How long the kubelet may still give out what it read before the change: its cache, and then its next look at the pod
SETTLES = timedelta(minutes=2)

OLD, NEW, ASK, UNCLEAR, NEXT = "old", "new", "ask", "unclear", "next"
_RANK = (OLD, UNCLEAR, ASK, NEXT, NEW)
#: What puts a Secret there, and where it says so. What is changed by hand is set back by it.
_MAKERS: dict[str, tuple[str, ...]] = {"ExternalSecret": ("spec", "target", "name"), "SealedSecret": (),
           "Certificate": ("spec", "secretName"),
           "VaultStaticSecret": ("spec", "destination", "name"), "VaultDynamicSecret": ("spec", "destination", "name"),
           "SopsSecret": ()}  # fmt: skip
#: A field with one of these in its path, or a variable with one in its name, is about a credential
_ABOUT = re.compile(r"(?i)secret|certificateRef|credential|password|basicAuth|token|authoriz")
_STORE = "secrets-store.csi.k8s.io"
#: Read by whoever serves them, as soon as they change
_SERVED = {"Ingress", "Gateway", "Route", "IngressRoute"}
_ROLLED = {"Deployment", "StatefulSet", "DaemonSet"}
#: Where a pod template says what its pods have, which is known from the pods
_OF_PODS = {"containers", "initContainers", "ephemeralContainers", "volumes", "imagePullSecrets"}


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _rows(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _name(v: Any) -> str:
    return sanitize.one_line(v)[:253] if isinstance(v, str) else ""


def _meta(o: Obj) -> Obj:
    return _dict(o.get("metadata"))


def _at(o: Any, *path: str) -> Any:
    for p in path:
        o = _dict(o).get(p)
    return o


@dataclass(frozen=True)
class Use:
    """One way in which a container has a Secret."""

    how: str  # variable, variables, file, subPath, pull, mount, store, named
    container: str  # "" for what is the pod's
    what: str  # the variable, or where the file is
    key: str = ""
    optional: bool = False

    def said(self) -> str:
        of = f"container {self.container}" if self.container else "the pod"
        return {
            "variable": f"{of} has it in the variable {self.what}",
            "variables": f"{of} has all of it as variables",
            "file": f"{of} has it as a file in {self.what}",
            "subPath": f"{of} has it as the file {self.what}, mounted with subPath",
            "pull": "the kubelet logs in to a registry with it",
            "mount": f"the kubelet mounts the volume {self.what} with it",
            "store": f"{of} has it as a file in {self.what}, from the store that the Secret is made from",
            "named": f"{of} is told its name in {self.what}, and asks the API for it",
        }[self.how]


def _told(c: Obj, name: str, ns: str, *, full_only: bool = False) -> Iterator[str]:
    """Where a container is given the name of the Secret, to fetch it itself. A short name alone may be a host, so the
    variable or the option has to be about a credential, or the name has its namespace with it."""
    full, name = f"{ns}/{name}", "" if full_only else name
    for e in _rows(c.get("env")):
        value, called = e.get("value"), _name(e.get("name"))
        if isinstance(value, str) and (value == full or (name and value == name and _ABOUT.search(called))):
            yield f"the variable {called}"
    words = [x for k in ("command", "args") if isinstance(c.get(k), list) for x in c[k] if isinstance(x, str)]
    for n, x in enumerate(words):
        option, _, value = x.rpartition("=")
        before = option or (words[n - 1] if n else "")
        if full in re.split(r"[\s=,'\"]+", x) or (
            name and value == name and before.startswith("-") and _ABOUT.search(before)
        ):
            yield "its arguments"


def uses(spec: Any, name: str, pulls: frozenset[str] = frozenset(), ns: str = "",
         stores: frozenset[str] = frozenset()) -> list[Use]:  # fmt: skip
    """How the containers of a pod spec get the Secret. ``pulls`` are the service accounts that pull with it, and
    ``stores`` the classes of the secrets-store driver that it is made from."""
    spec = _dict(spec)
    out: list[Use] = []
    kept: set[str] = set()  # volumes of the secrets-store driver with the same credential
    holds: dict[str, list[tuple[str, bool]]] = {}  # volume -> keys that are in it from this Secret, "" for all
    for v in _rows(spec.get("volumes")):
        volume = _name(v.get("name"))
        given = [_dict(v.get("secret"))] if _at(v, "secret", "secretName") == name else []
        given += [s for p in _rows(_at(v, "projected", "sources")) if (s := _dict(p.get("secret"))).get("name") == name]
        for s in given:
            keys = [_name(i.get("key")) for i in _rows(s.get("items"))] or [""]
            holds.setdefault(volume, []).extend((k, s.get("optional") is True) for k in keys)
        if _at(v, "csi", "driver") == _STORE and _at(v, "csi", "volumeAttributes", "secretProviderClass") in stores:
            kept.add(volume)
        for kind, source in v.items():
            if kind in ("secret", "projected") or not isinstance(source, dict):
                continue
            refs = [
                source.get("secretName"),
                *(_dict(x).get("name") for k, x in source.items() if k.endswith("ecretRef")),
            ]
            if name in refs:
                out.append(Use("mount", "", volume))
    for part in ("initContainers", "containers", "ephemeralContainers"):
        for c in _rows(spec.get(part)):
            who = _name(c.get("name"))
            for e in _rows(c.get("env")):
                ref = _dict(_at(e, "valueFrom", "secretKeyRef"))
                if ref.get("name") == name:
                    out.append(
                        Use("variable", who, _name(e.get("name")), _name(ref.get("key")), ref.get("optional") is True)
                    )
            for e in _rows(c.get("envFrom")):
                if (ref := _dict(e.get("secretRef"))).get("name") == name:
                    out.append(Use("variables", who, "", "", ref.get("optional") is True))
            out += [Use("named", who, at) for at in _told(c, name, ns)]
            for m in _rows(c.get("volumeMounts")):
                if _name(m.get("name")) in kept:
                    out.append(Use("subPath" if m.get("subPath") else "store", who, _name(m.get("mountPath"))))
                how = "subPath" if m.get("subPath") or m.get("subPathExpr") else "file"
                for key, optional in holds.get(_name(m.get("name")), ()):
                    out.append(Use(how, who, _name(m.get("mountPath")), key, optional))
    account = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
    if any(r.get("name") == name for r in _rows(spec.get("imagePullSecrets"))) or (
        account in pulls and not _rows(spec.get("imagePullSecrets"))
    ):
        out.append(Use("pull", "", ""))
    return list(dict.fromkeys(out))


# -- when it was changed -----------------------------------------------------------------------------------------------


def changed_at(secret: Obj) -> datetime | None:
    """When the values were last written, by the API server's own record of who set which field."""
    last = None
    for m in _rows(_meta(secret).get("managedFields")):
        held = _dict(m.get("fieldsV1"))
        at = runtime._time(m.get("time"))
        if at is not None and ("f:data" in held or "f:stringData" in held) and (last is None or at > last):
            last = at
    return last


# -- what the files hold -----------------------------------------------------------------------------------------------


@dataclass
class Workload:
    kind: str
    namespace: str
    name: str
    uses: list[Use]
    wants: int | None = None  # pods that there are, by its controller. None when nothing says
    pods: list[Obj] = field(default_factory=list)

    @property
    def where(self) -> str:
        return f"{self.kind} {self.namespace}/{self.name}"


def _template(o: Obj) -> Any:
    """The pod spec in an object of any kind that has one."""
    if o.get("kind") == "Pod":
        return o.get("spec")
    if o.get("kind") == "CronJob":
        return _at(o, "spec", "jobTemplate", "spec", "template", "spec")
    return _at(o, "spec", "template", "spec")


def _owner(o: Obj) -> tuple[str, str]:
    for r in _rows(_meta(o).get("ownerReferences")):
        if r.get("controller") is True:
            return _name(r.get("kind")), _name(r.get("name"))
    return "", ""


def _top(o: Obj, by: Mapping[tuple[str, str, str], Obj]) -> tuple[str, str]:
    """The workload that a pod is of in the end. A ReplicaSet that is not in the files still says its Deployment."""
    kind, name = _owner(o)
    ns = _name(_meta(o).get("namespace"))
    for _ in range(4):
        if (above := by.get((kind, ns, name))) is None:
            break
        up = _owner(above)
        if not up[0] or kind in _ROLLED:
            break
        kind, name = up
    digest = _name(_dict(_meta(o).get("labels")).get("pod-template-hash"))
    if kind == "ReplicaSet" and digest and name.endswith(f"-{digest}"):
        return "Deployment", name.removesuffix(f"-{digest}")
    return kind, name


def _names_it(
    v: Any, name: str, ns: str, far: bool, path: tuple[str, ...] = (), depth: int = 0, said: bool = False
) -> Iterator[tuple[str, ...]]:
    """Where an object names the Secret: a field about a credential that has its name. In an object of another
    namespace (``far``) its namespace has to stand beside the name. ``said``: what is around it is of kind Secret."""
    if depth > 24:
        return
    if isinstance(v, dict):
        space = v.get("namespace") or None
        elsewhere = space != ns if far or space is not None else False
        selects = set(v) <= {"name", "key", "optional", "namespace"} and "key" in v
        if v.get("name") == name and not elsewhere and v.get("kind") in (None, "Secret"):
            # `kind: Secret` beside it, or a name and a key, which a ConfigMap has as well and says so
            selects = selects and not any("configmap" in p.lower() for p in path[-2:])
            yield from [(*path, "name")] if said or selects or v.get("kind") else []
        for k, x in v.items():
            if x == name and elsewhere:
                continue
            if isinstance(x, dict | list) and v.get("kind") == "Secret":
                yield from _names_it(x, name, ns, far, (*path, str(k)), depth + 1, said=True)
                continue
            yield from _names_it(x, name, ns, far, (*path, str(k)), depth + 1)
    elif isinstance(v, list):
        for x in v[:2000]:
            if not (far and x == name):
                yield from _names_it(x, name, ns, far, path, depth + 1)
    elif isinstance(v, str) and v in (name, f"{ns}/{name}") and any(_ABOUT.search(p) for p in path[-3:]):
        yield path


def _pods_wanted(o: Obj) -> int | None:
    """How many pods there are by what controls them: its status where it has one, and else what it asks for."""
    status, kind = o.get("status"), o.get("kind")
    if kind in ("Job", "CronJob"):
        if not isinstance(status, dict):
            return None
        active = status.get("active")
        return len(_rows(active)) if kind == "CronJob" else active if isinstance(active, int) else 0
    for n in (_at(o, "status", "replicas"), _at(o, "status", "currentNumberScheduled"), _at(o, "spec", "replicas")):
        if isinstance(n, int) and not isinstance(n, bool):
            return n
    return 1 if kind in _ROLLED else None


@dataclass
class _World:
    name: str
    ns: str
    pulls: frozenset[str] = frozenset()
    stores: frozenset[str] = frozenset()
    classes: frozenset[str] = frozenset()
    there: dict[tuple[str, str, str], int] = field(default_factory=dict)  # workload -> its pods here that run
    direct: dict[tuple[str, str], int] = field(default_factory=dict)  # the same by what made the pod, a ReplicaSet say
    nodes: dict[str, list[datetime | None]] = field(
        default_factory=dict
    )  # node -> when pods on it that have it started
    workloads: dict[tuple[str, str, str], Workload] = field(default_factory=dict)
    immutable: bool = False
    recorded: datetime | None = None
    keys: frozenset[str] = frozenset()
    others: list[str] = field(default_factory=list)  # Secrets of the same name elsewhere
    makers: list[str] = field(default_factory=list)
    served: list[str] = field(default_factory=list)
    named: dict[str, str] = field(default_factory=dict)  # kind/name as --rereads takes it -> what is asked
    saw_pods: bool = False
    gaps: list[str] = field(default_factory=list)

    def uses(self, spec: Any) -> list[Use]:
        return uses(spec, self.name, self.pulls, self.ns, self.stores)


def _world(objects: Iterable[Any], name: str, ns: str) -> _World:
    w = _World(name, ns)
    held = [o for o in objects if isinstance(o, dict) and isinstance(o.get("kind"), str)]
    by = {(o["kind"], _name(_meta(o).get("namespace")), _name(_meta(o).get("name"))): o for o in held}
    # What names no namespace may be of this one, and is not left out without a word.
    here = [o for o in held if (_meta(o).get("namespace") or ns) == ns]
    far = [o for o in held if (_meta(o).get("namespace") or ns) != ns]
    w.pulls = frozenset(
        _name(_meta(o).get("name"))
        for o in here
        if o["kind"] == "ServiceAccount" and any(r.get("name") == name for r in _rows(o.get("imagePullSecrets")))
    )
    classes = {_name(_meta(o).get("name")): o for o in here if o["kind"] == "SecretProviderClass"}
    made = (_rows(_at(o, "spec", "secretObjects")) for o in classes.values())
    w.classes = frozenset(classes)
    w.stores = frozenset(
        n for n, rows in zip(classes, made, strict=True) if any(r.get("secretName") == name for r in rows)
    )
    w.makers += [f"SecretProviderClass {ns}/{n}" for n in sorted(w.stores)]
    for o in held:
        if o["kind"] == "Secret":
            _secret(w, o)
    for o in here:
        if o["kind"] == "Pod":
            _pod(w, o, by)
    for o in here:
        if o["kind"] not in ("Pod", "Secret", "ServiceAccount", "Event", "SecretProviderClass"):
            _object(w, o)
    for o in far:
        if o["kind"] not in ("Secret", "Event"):
            _far(w, o)
    for x in w.workloads.values():
        if not x.uses:
            x.uses = list(dict.fromkeys(u for p in x.pods for u in w.uses(p.get("spec"))))
    return w


def _secret(w: _World, o: Obj) -> None:
    """Of a Secret its times and the names of its keys. Of several copies of it the latest change counts."""
    meta = _meta(o)
    space, called = _name(meta.get("namespace")) or w.ns, meta.get("name")
    if called == w.name and space == w.ns:
        w.immutable |= o.get("immutable") is True
        at = changed_at(o)
        if w.recorded is None or (at is not None and at > w.recorded):
            w.recorded = at
            w.keys = frozenset(_name(k) for p in ("data", "stringData") for k in _dict(o.get(p)))
        return
    if called == w.name:
        w.others.append(f"{space}/{w.name}")
    # What copies Secrets from one namespace to others writes on the copy where it is from.
    if f"{w.ns}/{w.name}" in _dict(meta.get("annotations")).values():
        w.named[f"secret/{_name(called)}"] = f"Secret {space}/{_name(called)} is a copy of it: who has that one?"


def _stored(w: _World, where: str, spec: Obj) -> None:
    for v in _rows(spec.get("volumes")):
        used = _at(v, "csi", "volumeAttributes", "secretProviderClass")
        if _at(v, "csi", "driver") == _STORE and isinstance(used, str) and used not in w.classes:
            w.gaps.append(
                f"{where} mounts the SecretProviderClass {_name(used)}, not in these files, and may be what the "
                "Secret is made from"
            )


def _pod(w: _World, o: Obj, by: Mapping[tuple[str, str, str], Obj]) -> None:
    w.saw_pods = True
    if _at(o, "status", "phase") in ("Succeeded", "Failed"):
        return
    called, spec = _name(_meta(o).get("name")), _dict(o.get("spec"))
    top, of = _top(o, by)
    key = (top or "Pod", w.ns, of or called)
    w.there[key] = w.there.get(key, 0) + 1
    w.direct[_owner(o)] = w.direct.get(_owner(o), 0) + 1
    _stored(w, f"{key[0]} {w.ns}/{key[2]}", spec)
    if w.uses(spec):
        w.workloads.setdefault(key, Workload(*key, [])).pods.append(o)
        node = _name(spec.get("nodeName"))
        w.nodes.setdefault(node, []).append(runtime._time(_at(o, "status", "startTime")))


def _object(w: _World, o: Obj) -> None:
    """What makes pods, what makes the Secret, and what only names it."""
    kind, called = o["kind"], _name(_meta(o).get("name"))
    where = f"{kind} {w.ns}/{called}" if _meta(o).get("namespace") else f"{kind} {called}"
    target: tuple[str, ...] = ()
    if kind in _MAKERS:
        target = _MAKERS[kind]
        if (_at(o, *target) if target else None) == w.name or (
            (not target or _at(o, *target) is None) and called == w.name
        ):
            w.makers.append(where)
    spec = _template(o)
    runs = isinstance(spec, dict) and "containers" in spec
    if runs:
        _stored(w, where, spec)
        found = w.uses(spec)
        if found and _owner(o)[0] and kind not in _ROLLED:
            # The ReplicaSet of an earlier template may still have pods, and a Job belongs to its CronJob.
            n, have = _pods_wanted(o), w.direct.get((kind, called), 0)
            if n is None or have < n:
                w.gaps.append(f"{where} has {'pods' if n is None else n}, and {have or 'none'} of them in these files")
        elif found:
            x = w.workloads.setdefault((kind, w.ns, called), Workload(kind, w.ns, called, []))
            x.uses, x.wants = found, _pods_wanted(o)
    for path in dict.fromkeys(_names_it(o, w.name, w.ns, False)):
        if path == target or path[0] == "metadata" or (runs and "template" in path):
            continue
        if (kind, w.ns, called) in w.there and _OF_PODS & set(path):
            continue
        if kind in _SERVED:
            w.served.append(f"{where} ({'.'.join(path)})")
        else:
            w.named[f"{kind}/{called}".lower()] = f"{where} ({'.'.join(path)}): when does it read the Secret again?"


def _far(w: _World, o: Obj) -> None:
    """An object of another namespace, which has to say the namespace of the Secret too."""
    kind, called = o["kind"], _name(_meta(o).get("name"))
    where = f"{kind} {_name(_meta(o).get('namespace'))}/{called}"
    spec = _dict(_template(o))
    told = [at for p in ("initContainers", "containers") for c in _rows(spec.get(p))
            for at in _told(c, w.name, w.ns, full_only=True)]  # fmt: skip
    told += [".".join(p) for p in _names_it(o, w.name, w.ns, True) if p[0] != "metadata"]
    if told and not _owner(o)[0]:
        w.named[f"{kind}/{called}".lower()] = f"{where} ({told[0]}): when does it read the Secret again?"


# -- who has which -----------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _When:
    """What decides which value a container has, beside the container itself."""

    changed: datetime
    now: datetime
    seen: datetime  # when the files were written
    immutable: bool = False


def _states(pod: Obj) -> dict[str, tuple[str, datetime | None]]:
    """Each container: it runs (since), is over (began), or waits. One of which the files say nothing is not in it."""
    out: dict[str, tuple[str, datetime | None]] = {}
    for part in ("initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses"):
        for s in _rows(_at(pod, "status", part)):
            state = _dict(s.get("state"))
            for word, field_ in (("running", "running"), ("over", "terminated"), ("waiting", "waiting")):
                if isinstance(state.get(field_), dict):
                    out[_name(s.get("name"))] = word, runtime._time(state[field_].get("startedAt"))
                    break
    return out


def _leaves(pod: Obj, container: str) -> bool:
    """Whether what an init container wrote is where another one can read it. A migration leaves nothing."""
    spec = _dict(pod.get("spec"))
    fixed = {
        _name(v.get("name"))
        for v in _rows(spec.get("volumes"))
        if {"secret", "configMap", "projected", "downwardAPI"} & set(v)
    }
    shared = {_name(v.get("name")) for v in _rows(spec.get("volumes")) if "persistentVolumeClaim" in v}
    writes: set[str] = set()
    others: set[str] = set()
    for c in (*_rows(spec.get("initContainers")), *_rows(spec.get("containers"))):
        mine = _name(c.get("name")) == container
        for m in _rows(c.get("volumeMounts")):
            if mine and m.get("readOnly") is not True:
                writes.add(_name(m.get("name")))
            elif not mine:
                others.add(_name(m.get("name")))
    return bool((writes - fixed) & (others | shared))  # a claim may be mounted in other pods


def _has(w: _World, pod: Obj, use: Use, t: _When) -> tuple[str, str]:
    """Which value a container has, and why."""
    if use.how == "pull":
        return NEXT, "it is read when an image is pulled"
    pod_start = runtime._time(_at(pod, "status", "startTime"))
    state, start = _states(pod).get(use.container, ("", None))
    once = _at(pod, "spec", "restartPolicy") == "Never"  # one that is over stays so, and what it wrote is used
    first = use.container in {_name(c.get("name")) for c in _rows(_at(pod, "spec", "initContainers"))}
    if use.how == "mount":
        state, start = ("running" if pod_start else ""), pod_start
    elif not state and _at(pod, "status", "phase") == "Pending" and not _rows(_at(pod, "status", "containerStatuses")):
        state = "waiting"
    made = (first or (once and _leaves(pod, use.container))) and state == "over"
    if made:
        start = start or pod_start
    if t.immutable and pod_start is not None:
        if pod_start < t.changed:
            return OLD, "the Secret is immutable, and the node keeps the old one as long as this pod is there"
        node = _name(_at(pod, "spec", "nodeName"))
        if any(x is None or x < t.changed for x in w.nodes.get(node, ())):
            return (
                UNCLEAR,
                f"the Secret is immutable, and another pod on {node or 'its node'} may keep the old one",
            )
    if state == "waiting" or (state == "over" and not made):
        if t.seen < t.changed + SETTLES:
            return UNCLEAR, "it is about to start, and the kubelet may still give it the old one"
        return NEXT, "it does not run, and takes what is there when it starts"
    if start is None:
        return UNCLEAR, "the files do not say since when it runs"
    when = start.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    if start >= t.changed + SETTLES:
        return NEW, f"started {when}, after the change"
    if start >= t.changed:
        return UNCLEAR, f"started {when}, so soon after the change that the kubelet may have given it the old one"
    if made and not _leaves(pod, use.container):
        return NEXT, "it ran before the change and is over, and no other container has a folder that it wrote to"
    if made:
        return OLD, "it ran before the change, and what it made of the old value is still there"
    if use.how == "file":
        if t.now < t.changed + SETTLES:
            return UNCLEAR, "the kubelet exchanges the file within two minutes, which are not over"
        return ASK, f"the file is new, and the program runs since {when}: does it read the file again?"
    if use.how == "store":
        return ASK, f"runs since {when}: does the driver exchange its files (rotation), and does the program read them?"
    if use.how == "named":
        return ASK, f"runs since {when}: does it ask the API for the Secret again?"
    return OLD, f"runs since {when}, before the change"


def _restart(w: Workload) -> str:
    ns, name = shlex.quote(w.namespace), shlex.quote(w.name)
    if w.kind in _ROLLED:
        return f"kubectl rollout restart {w.kind.lower()}/{name} -n {ns}"
    if w.kind == "Pod":
        return f"kubectl delete pod {name} -n {ns}"
    return ""


def study(objects: Iterable[Any], name: str, ns: str, *, now: datetime, changed: datetime | None = None,
          before: bool = False, rereads: Sequence[str] = (), seen: datetime | None = None,
          gaps: Sequence[str] = ()) -> Obj:  # fmt: skip
    """What is known of a Secret that is about to be changed (``before``), or was. ``seen`` is when the pods were
    written down, and ``gaps`` what the files themselves lack."""
    w = _world(objects, name, ns)
    if before and changed is not None:
        raise ConfigError("--before is for a Secret that is not changed yet, and --changed says when it was")
    source = "--changed" if changed is not None else ""
    if not before and w.recorded is not None and (changed is None or w.recorded > changed):
        # Of two times the later one: whoever started between them has the old value.
        source = "the Secret's own record" + (", which is later than --changed" if changed is not None else "")
        changed = w.recorded
    if changed is not None and changed > now + timedelta(minutes=5):
        raise ConfigError("the change is said to be in the future: look at the clocks, or use --before")
    lacks = [*gaps, *w.gaps]
    told = {x.lower() for x in rereads}
    if unknown := told - {f"{x.kind}/{x.name}".lower() for x in w.workloads.values()} - set(w.named):
        raise ConfigError(f"--rereads {min(unknown)}: nothing of that name has the Secret here")
    when = None if changed is None else _When(changed, now, min(seen or now, now), w.immutable)
    if when is not None and when.seen < when.changed:
        lacks.append("the pods were written down before the change: export them again")
    rows = [_row(w, x, when, f"{x.kind}/{x.name}".lower() in told, before, lacks)
            for x in sorted(w.workloads.values(), key=lambda x: (x.kind, x.name))]  # fmt: skip
    if not rows:
        lacks.append("nothing in these files has it: give the workloads and the pods of the namespace")
    if not before and changed is None:
        lacks.append(
            "when it was changed is not known: kubectl shows it with --show-managed-fields, or say it with --changed"
        )
    if not before and not w.saw_pods and any(x.wants != 0 for x in w.workloads.values()):
        lacks.append("there is no pod in these files, and what runs is in the pods")
    questions = [q for k, q in w.named.items() if k not in told]
    states = [r["has"] for r in rows if r["has"]]
    missing = [m for r in rows for m in r["missing"]]
    lacks = list(dict.fromkeys(lacks))
    if before:
        verdict = "blocked" if missing or w.immutable else "not-determined" if lacks else "planned"
    elif OLD in states or missing:
        verdict = "no"
    elif lacks or questions or not states or {ASK, UNCLEAR} & set(states):
        verdict = "not-determined"
    else:
        verdict = "yes"
    return {
        "secret": f"{ns}/{name}", "before": before, "mayBeRevoked": None if before else verdict, "verdict": verdict,
        "changed": changed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if changed else None,
        "changedFrom": source if changed else None, "workloads": rows, "madeBy": w.makers, "servedBy": w.served,
        "immutable": w.immutable, "questions": questions, "sameNameElsewhere": sorted(set(w.others)),
        "notDetermined": lacks,
        "limits": ["This is how it was when the files were written.",
                   "A program that asks the API for the Secret and is not told its name is in no manifest: see who may "
                   f"read it with `kubectl auth can-i get secret/{shlex.quote(name)} -n {shlex.quote(ns)} --as=...`.",
                   "Whoever has a copy outside of the cluster is not seen."],
    }  # fmt: skip


def _row(w: _World, x: Workload, when: _When | None, rereads: bool, before: bool, gaps: list[str]) -> Obj:
    pods: list[Obj] = []
    for p in sorted(x.pods, key=lambda p: _name(_meta(p).get("name"))):
        for u in w.uses(p.get("spec")) if when else ():
            has, why = _has(w, p, u, when) if when else ("", "")
            if has == ASK and rereads:
                has, why = NEW, "you said that the program reads it again"
            pods.append({"pod": _name(_meta(p).get("name")), "use": u.said(), "has": has, "why": why})
    worst = next((s for s in _RANK if any(p["has"] == s for p in pods)), None)
    here = w.there.get((x.kind, x.namespace, x.name), 0)
    if not before and x.kind != "Pod":
        if x.wants == 0 and not here and when:
            worst = NEXT if when.seen >= when.changed + SETTLES else UNCLEAR
        elif x.wants is not None and here < x.wants:
            gaps.append(f"{x.where} has {x.wants} pods and {here or 'none'} of them in these files")
        elif x.wants is None and not here:
            gaps.append(f"{x.where} makes pods, none is in these files, and it does not say how many there are")
    missing = [f"{x.where}: the Secret has no key {u.key}, and {u.said()}" for u in x.uses
               if u.key and w.keys and u.key not in w.keys and not u.optional]  # fmt: skip
    asks = {"file", "store", "named"}
    restart = any(u.how != "pull" and not (u.how in asks and rereads) for u in x.uses)
    return {"workload": x.where, "uses": [u.said() for u in x.uses], "needsRestart": restart, "has": worst,
            "pods": pods, "missing": missing, "restart": _restart(x) if restart else ""}  # fmt: skip


def exit_code(r: Obj) -> int:
    return {"yes": 0, "planned": 0, "no": 1, "blocked": 1}.get(r["verdict"], 5)


_SAYS = {
    "yes": "yes, as far as the cluster shows: every container that has it started after the change",
    "no": "no: the old value is still in use",
    "not-determined": "not determined",
    "planned": "this is what has it",
    "blocked": "not like this",
}


def text(r: Obj) -> str:
    head = f"Secret {r['secret']}"
    if r["before"]:
        out = [f"{head}, before it is changed: {_SAYS[r['verdict']]}"]
    else:
        when = f", changed {r['changed']} (by {r['changedFrom']})" if r["changed"] else ""
        out = [f"{head}{when}. May the old value be revoked? {_SAYS[r['verdict']]}"]
    if r["immutable"] and r["before"]:
        out.append("it is immutable and cannot be changed: make one of another name, and let the workloads name that")
    for m in r["madeBy"]:
        out.append(f"made by {m}: change it at its source, or it is set back")
    for x in r["workloads"]:
        out += ["", x["workload"]]
        out += [f"  {u}" for u in x["uses"]]
        by: dict[tuple[str, str], list[str]] = {}
        for p in x["pods"]:
            by.setdefault((p["has"], p["why"]), []).append(p["pod"])
        for (has, why), names in sorted(by.items(), key=lambda i: _RANK.index(i[0][0])):
            shown = ", ".join(dict.fromkeys(names[:5])) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
            out.append(f"  {has.upper()} {shown}: {why}")
        out += [f"  WOULD NOT START {m}" for m in x["missing"]]
    for title, rows in (("read again by who serves it", r["servedBy"]), ("asked", r["questions"]),
                        ("the same name elsewhere, which may be a copy", r["sameNameElsewhere"]),
                        ("not determined", r["notDetermined"]), ("limits", r["limits"])):  # fmt: skip
        if rows:
            out += ["", f"{title}:", *(f"  - {x}" for x in rows)]
    if steps := _steps(r):
        out += ["", "in this order:", *(f"  {n}. {s}" for n, s in enumerate(steps, 1))]
    return "\n".join(sanitize.defuse_service_messages(sanitize.visible(line)) for line in out)


def _steps(r: Obj) -> list[str]:
    if r["verdict"] == "yes":
        return ["revoke the old value"]
    out = []
    if r["before"]:
        out.append("make the new value beside the old one, so that both are taken for a while")
        out.append(f"change {r['madeBy'][0] if r['madeBy'] else 'the Secret'}")
    for x in r["workloads"]:
        if not x["needsRestart"] or not (r["before"] or x["has"] in (OLD, UNCLEAR, ASK, None)):
            continue
        if x["restart"]:
            out.append(f"{x['restart']}   (what it interrupts: kube-noob plan '{x['restart']}')")
        else:
            out.append(f"start {x['workload']} again, which kubectl has no one command for")
    out.append("ask this again with the pods of that time, and revoke the old value when it says yes")
    return out
