"""What StackRox holds of a workload, a process and an API request, made from the files people export.

A port of the parts of StackRox that turn a Kubernetes object into its own (``pkg/protoconv/resources``, the Service,
Route, NetworkPolicy and RBAC stores of its sensor, and the audit log reader of its node agent), for
``kube_noob.rhacs_engine`` to ask a policy about. An object of a shape that Kubernetes would refuse is
:class:`Unreadable`, and nothing is said of it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

from kube_noob import cel
from kube_noob import rhacs_engine as eng

Obj = dict[str, Any]

#: The kinds StackRox makes a "deployment" of.
WORKLOADS = ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController", "Job", "CronJob", "Pod",
             "DeploymentConfig")  # fmt: skip
#: The kinds that say something of a workload from outside it.
AROUND = ("Service", "Route", "NetworkPolicy", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "Namespace")
_GROUPS = {
    "Deployment": "apps", "DaemonSet": "apps", "StatefulSet": "apps", "ReplicaSet": "apps", "Job": "batch",
    "CronJob": "batch", "ReplicationController": "", "Pod": "", "Service": "", "Namespace": "",
    "DeploymentConfig": "apps.openshift.io", "Route": "route.openshift.io", "NetworkPolicy": "networking.k8s.io",
    "Role": "rbac.authorization.k8s.io", "ClusterRole": "rbac.authorization.k8s.io",
    "RoleBinding": "rbac.authorization.k8s.io", "ClusterRoleBinding": "rbac.authorization.k8s.io",
}  # fmt: skip


class Unreadable(ValueError):
    """An object that is not of the shape Kubernetes takes, and where."""


def kind_of(o: Any) -> str:
    """The kind, where it is one of those above in the API group it belongs to."""
    if not isinstance(o, dict):
        return ""
    kind, api = o.get("kind"), o.get("apiVersion")
    if not isinstance(kind, str) or not isinstance(api, str) or kind not in _GROUPS:
        return ""
    group = api.rpartition("/")[0]
    old = kind in ("DeploymentConfig", "Route")
    return kind if group == _GROUPS[kind] or (old and group == "") else ""


def _map(v: Any, at: str) -> Obj:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise Unreadable(f"{at} is not a mapping")
    return v


def _seq(v: Any, at: str) -> list[Any]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise Unreadable(f"{at} is not a list")
    return v


def _maps(v: Any, at: str) -> list[Obj]:
    return [_map(x, at) for x in _seq(v, at)]


def _text(v: Any, at: str) -> str:
    if v is None:
        return ""
    if not isinstance(v, str):
        raise Unreadable(f"{at} is not text")
    return v


def _flag(v: Any, at: str, default: bool = False) -> bool:
    if v is None:
        return default
    if not isinstance(v, bool):
        raise Unreadable(f"{at} is neither true nor false")
    return v


def _whole(v: Any, at: str, bits: int = 32) -> int:
    if v is None:
        return 0
    if isinstance(v, bool) or not isinstance(v, int) or not -(2 ** (bits - 1)) <= v < 2 ** (bits - 1):
        raise Unreadable(f"{at} is not a whole number")
    return v


def _strings(v: Any, at: str) -> dict[str, str]:
    return {_text(k, at): _text(x, at) for k, x in _map(v, at).items()}


def _texts(v: Any, at: str) -> list[str]:
    return [_text(x, at) for x in _seq(v, at)]


def _amount(v: Any, at: str) -> Fraction:
    if v is None:
        return Fraction(0)
    if isinstance(v, bool) or not isinstance(v, str | int | float):
        raise Unreadable(f"{at} is not an amount")
    try:
        return cel._quantity(v if isinstance(v, str) else repr(v))[0]
    except cel.CelError as exc:
        raise Unreadable(f"{at} is not an amount") from exc
    except cel.Unsupported as exc:
        raise Unreadable(f"{at} is an amount that is not followed here") from exc


# -- the name of an image ----------------------------------------------------------------------------------------------

_HOST = r"(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])"
_DOMAIN = rf"(?:{_HOST}(?:\.{_HOST})*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?"
_PART = r"[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*"
_REMOTE = rf"{_PART}(?:/{_PART})*"
_DIGEST = r"[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][0-9A-Fa-f]{32,}"
_REFERENCE = re.compile(rf"((?:{_DOMAIN}/)?{_REMOTE})(?::(\w[\w.-]{{0,127}}))?(?:@({_DIGEST}))?\Z", re.ASCII)
_NAME = re.compile(rf"(?:({_DOMAIN})/)?({_REMOTE})\Z", re.ASCII)
_HASH = {"sha256": 64, "sha384": 96, "sha512": 128}


def _digest(text: str) -> bool:
    algorithm, _, encoded = text.partition(":")
    return re.fullmatch(r"[a-f0-9]+", encoded, re.ASCII) is not None and _HASH.get(algorithm) == len(encoded)


def image(text: str) -> Obj:
    """``GenerateImageFromString``: registry, remote and tag as Docker reads a name, ``latest`` where neither a tag
    nor a digest is given, and nothing at all of a name that cannot be read."""
    bad: Obj = {"Id": "", "Name": {"Registry": "", "Remote": "", "Tag": ""}}
    if re.fullmatch(r"[a-f0-9]{64}", text, re.ASCII):
        return {"Id": "sha256:" + text, "Name": {"Registry": "", "Remote": "", "Tag": ""}}
    if _digest(text):
        return {"Id": text, "Name": {"Registry": "", "Remote": "", "Tag": ""}}
    first, slash, rest = text.partition("/")
    if not slash:
        domain, remote = "docker.io", "library/" + text
    elif first == "localhost" or any(c in first for c in ".:") or first.lower() != first:
        domain, remote = first, rest
    else:
        domain, remote = "docker.io", text
    if domain == "index.docker.io":
        domain = "docker.io"
    if domain == "docker.io" and "/" not in remote:
        remote = "library/" + remote
    if remote.partition(":")[0].lower() != remote.partition(":")[0]:
        return bad
    m = _REFERENCE.match(f"{domain}/{remote}")
    if m is None:
        return bad
    n = _NAME.match(m.group(1))
    if n is None or len(n.group(2)) > 255 or (m.group(3) and not _digest(m.group(3))):
        return bad
    tag = m.group(2) or ("" if m.group(3) else "latest")
    return {"Id": m.group(3) or "", "Name": {"Registry": n.group(1) or "", "Remote": n.group(2), "Tag": tag}}


#: What somebody who has only a manifest does not know of an image.
UNSCANNED = eng.Unseen("what is in the image")


def unseen_image(why: eng.Unseen = UNSCANNED) -> Obj:
    return {"Metadata": why, "Scan": why, "Scanned": why, "SignatureVerificationData": why}


# -- a workload --------------------------------------------------------------------------------------------------------

#: The type StackRox gives a volume, and which fields of it are its source.
_VOLUMES: dict[str, tuple[str, tuple[str, ...]]] = {
    "azureDisk": ("AzureDisk", ("diskName",)),
    "azureFile": ("AzureFile", ("shareName",)),
    "cephfs": ("CephFS", ("path",)),
    "cinder": ("Cinder", ("volumeID",)),
    "configMap": ("ConfigMap", ("name",)),
    "awsElasticBlockStore": ("AWSElasticBlockStore", ("volumeID",)),
    "emptyDir": ("EmptyDir", ("medium",)),
    "gcePersistentDisk": ("GCEPersistentDisk", ("pdName",)),
    "gitRepo": ("GitRepo", ("repository",)),
    "glusterfs": ("Glusterfs", ("path",)),
    "hostPath": ("HostPath", ("path",)),
    "nfs": ("NFS", ("server", "path")),
    "persistentVolumeClaim": ("PersistentVolumeClaim", ("claimName",)),
    "rbd": ("RBD", ("pool", "image")),
    "secret": ("Secret", ("secretName",)),
}
_PROBE = ("exec", "httpGet", "tcpSocket", "grpc")
_PROBE_NUMBERS = ("initialDelaySeconds", "timeoutSeconds", "periodSeconds", "successThreshold", "failureThreshold")


def _volume(v: Any, at: str) -> tuple[str, str, str]:
    o = _map(v, at)
    found = [k for k in o if k != "name" and o[k] is not None]
    kind = next((k for k in found if k in _VOLUMES), "")
    if not kind:
        return _text(o.get("name"), at), "unknown", ""
    name, parts = _VOLUMES[kind]
    held = _map(o[kind], f"{at}.{kind}")
    return _text(o.get("name"), at), name, "/".join(_text(held.get(p), f"{at}.{kind}.{p}") for p in parts)


def _environment(e: Any, at: str) -> Obj:
    o = _map(e, at)
    name, source = _text(o.get("name"), at), o.get("valueFrom")
    if source is None:
        word, value = "RAW", _text(o.get("value"), at)
    else:
        s = _map(source, at)

        def said(key: str, *parts: str) -> list[str]:
            held = _map(s[key], f"{at}.{key}")
            return [_go_quoted(_text(held.get(p), f"{at}.{key}")) for p in parts]

        if s.get("secretKeyRef") is not None:
            a, b = said("secretKeyRef", "name", "key")
            word, value = "SECRET_KEY", f"Refers to secret {a} with key {b}"
        elif s.get("configMapKeyRef") is not None:
            a, b = said("configMapKeyRef", "name", "key")
            word, value = "CONFIG_MAP_KEY", f"Refers to config map {a} with key {b}"
        elif s.get("fieldRef") is not None:
            word, value = "FIELD", f"Refers to field {said('fieldRef', 'fieldPath')[0]}"
        elif s.get("resourceFieldRef") is not None:
            a, b = said("resourceFieldRef", "resource", "containerName")
            word, value = "RESOURCE_FIELD", f"Refers to resource {a} from container {b}"
        else:
            word, value = "UNKNOWN", "Unknown environment value reference"
    return {"Key": name, "Source": word, "EnvironmentVariable": {"EnvVar": f"{word}\t{name}\t{value}"}}


def _go_quoted(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _probe(v: Any, at: str) -> Obj:
    o = _map(v, at)
    held = any(o.get(k) is not None for k in (*_PROBE, "terminationGracePeriodSeconds"))
    return {"Defined": held or any(_whole(o.get(k), at) for k in _PROBE_NUMBERS)}


_SECCOMP = {"Unconfined": 0, "Localhost": 2}
_PROPAGATION = {"HostToContainer": 1, "Bidirectional": 2}


def _seccomp(*contexts: Obj) -> Obj | None:
    for c in contexts:
        if c.get("seccompProfile") is not None:
            word = _text(_map(c["seccompProfile"], "seccompProfile").get("type"), "seccompProfile.type")
            return {"Type": _SECCOMP.get(word, 1)}
    return None


def _within(m: Obj, at: str) -> Any:
    """The part of a volume that is mounted, where it is not all of it."""
    if _text(m.get("subPathExpr"), at):
        return eng.Unseen("which folder of the volume is mounted: a variable says it (subPathExpr)")
    return _text(m.get("subPath"), at)


def _container(c: Any, init: bool, pod: Obj, volumes: Mapping[str, tuple[str, str]], annotations: Mapping[str, str],
               ports: list[Obj], at: str) -> Obj:  # fmt: skip
    o = _map(c, at)
    name = _text(o.get("name"), f"{at}.name")
    at = f"{at} {name!r}" if name else at
    sc = _map(o.get("securityContext"), f"{at}.securityContext")
    caps = _map(sc.get("capabilities"), f"{at}.capabilities")
    held = _map(o.get("resources"), f"{at}.resources")
    asks, most = _map(held.get("requests"), at), _map(held.get("limits"), at)
    mounts = []
    for m in _maps(o.get("volumeMounts"), f"{at}.volumeMounts"):
        volume = _text(m.get("name"), at)
        kind, source = volumes.get(volume, ("unknown", ""))
        if kind == "Secret":
            continue  # StackRox keeps these apart, and no criterion about volumes sees them.
        mounts.append({
            "Name": volume, "Source": source, "Destination": _text(m.get("mountPath"), at), "Type": kind,
            "ReadOnly": _flag(m.get("readOnly"), at),
            "MountPropagation": _PROPAGATION.get(_text(m.get("mountPropagation"), at), 0),
            # Not StackRox's: which part of the volume is mounted
            **({"Within": within} if (within := _within(m, at)) else {}),
        })  # fmt: skip
    for p in _maps(o.get("ports"), f"{at}.ports"):
        host = _whole(p.get("hostPort"), f"{at}.ports.hostPort")
        ports.append({
            "Name": _text(p.get("name"), at), "ContainerPort": _whole(p.get("containerPort"), f"{at}.containerPort"),
            "Protocol": _text(p.get("protocol"), at) or "TCP",
            "ExposureInfos": [{"Level": eng.ENUMS["exposure"].index("HOST"), "NodePort": host}] if host else [],
        })  # fmt: skip

    def size(o: Obj, what: str) -> Fraction:
        return _amount(o.get(what), f"{at}: {what}")

    def megabytes(o: Obj) -> float:
        n = size(o, "memory")
        return eng.f32(float(n.__ceil__() if n >= 0 else n.__floor__()) / 1048576)

    return {
        "Name": name,
        "Type": "INIT" if init else "REGULAR",
        "Image": {**image(_text(o.get("image"), f"{at}.image")), **unseen_image()},
        "Config": {
            "AppArmorProfile": annotations.get(f"container.apparmor.security.beta.kubernetes.io/{name}", ""),
            "Env": [_environment(e, f"{at}.env") for e in _seq(o.get("env"), f"{at}.env")],
        },
        "SecurityContext": {
            "Privileged": _flag(sc.get("privileged"), at),
            "ReadOnlyRootFilesystem": _flag(sc.get("readOnlyRootFilesystem"), at),
            "AllowPrivilegeEscalation": _flag(sc.get("allowPrivilegeEscalation"), at, True),
            "AddCapabilities": _texts(caps.get("add"), at),
            "DropCapabilities": _texts(caps.get("drop"), at),
            "SeccompProfile": _seccomp(sc, pod),
        },
        "Resources": {
            "CpuCoresRequest": eng.f32(float(size(asks, "cpu"))),
            "CpuCoresLimit": eng.f32(float(size(most, "cpu"))),
            "MemoryMbRequest": megabytes(asks),
            "MemoryMbLimit": megabytes(most),
        },
        "Volumes": mounts,
        "LivenessProbe": _probe(o.get("livenessProbe"), f"{at}.livenessProbe"),
        "ReadinessProbe": _probe(o.get("readinessProbe"), f"{at}.readinessProbe"),
    }


def _tracked(o: Obj) -> bool:
    """Whether something StackRox watches owns this: it looks at the owner then, and not at this."""
    return bool(_owners(o))


def _owners(o: Obj) -> list[tuple[str, str]]:
    out = []
    for r in _maps(_map(o.get("metadata"), "metadata").get("ownerReferences"), "ownerReferences"):
        api = _text(r.get("apiVersion"), "ownerReferences")
        host = api.partition("/")[0] if "/" in api else ""
        native = host.count(".") < 2 or host.endswith((".k8s.io", ".openshift.io"))
        if r.get("kind") in WORKLOADS and native:
            out.append((r["kind"], _text(r.get("name"), "ownerReferences")))
    return out


@dataclass
class Workload:
    kind: str
    namespace: str
    name: str
    labels: dict[str, str]
    pod_labels: dict[str, str]
    #: The labels a Service or a selector of a controller finds its pods by.
    held: Obj
    source: Obj = field(repr=False, default_factory=dict)

    @property
    def ref(self) -> str:
        return f"{self.kind}/{self.namespace}/{self.name}"


def workload(o: Obj) -> Workload | None:
    """What StackRox makes of one object, or None where it looks at the owner in its place."""
    kind = kind_of(o)
    if kind not in WORKLOADS:
        raise Unreadable("not a workload")
    if _tracked(o):
        return None
    meta, spec = _map(o.get("metadata"), "metadata"), _map(o.get("spec"), "spec")
    if kind == "Pod":
        template: Obj = {"metadata": meta, "spec": spec}
    elif kind == "CronJob":
        job = _map(_map(spec.get("jobTemplate"), "spec.jobTemplate").get("spec"), "spec.jobTemplate.spec")
        template = _map(job.get("template"), "spec.jobTemplate.spec.template")
    else:
        template = _map(spec.get("template"), "spec.template")
    pod = _map(template.get("spec"), "the pod's spec")
    annotations = _strings(meta.get("annotations"), "metadata.annotations")
    volumes: dict[str, tuple[str, str]] = {}
    for v in _seq(pod.get("volumes"), "volumes"):
        name, what, where = _volume(v, "volumes")
        volumes[name] = (what, where)
    ports: list[Obj] = []
    context = _map(pod.get("securityContext"), "securityContext")
    if not _seq(pod.get("containers"), "containers"):
        raise Unreadable("it has no container")
    containers = [
        _container(c, key == "initContainers", context, volumes, annotations, ports, key)
        for key in ("initContainers", "containers")
        for c in _seq(pod.get(key), key)
    ]
    if kind == "DaemonSet":
        replicas = _whole(_map(o.get("status"), "status").get("numberAvailable"), "status.numberAvailable")
    else:
        replicas = _whole(spec.get("replicas"), "spec.replicas") if kind not in ("Job", "CronJob", "Pod") else 0
    namespace = _text(meta.get("namespace"), "metadata.namespace") or "default"
    labels = _strings(meta.get("labels"), "metadata.labels")
    held: Obj = {
        "Name": _text(meta.get("name"), "metadata.name"),
        "Type": kind,
        "Namespace": namespace,
        "Labels": labels,
        "Annotations": annotations,
        "Replicas": replicas,
        "ServiceAccount": _text(pod.get("serviceAccountName"), "serviceAccountName") or "default",
        "ServiceAccountPermissionLevel": eng.ENUMS["permission"].index("NONE"),
        "AutomountServiceAccountToken": _flag(pod.get("automountServiceAccountToken"), "automount", True),
        "HostNetwork": _flag(pod.get("hostNetwork"), "hostNetwork"),
        "HostPid": _flag(pod.get("hostPID"), "hostPID"),
        "HostIpc": _flag(pod.get("hostIPC"), "hostIPC"),
        "RuntimeClass": _text(pod.get("runtimeClassName"), "runtimeClassName"),
        "Ports": ports,
        "Containers": containers,
        "NetworkPoliciesApplied": {"HasIngressNetworkPolicy": False, "HasEgressNetworkPolicy": False},
    }
    pod_labels = _strings(_map(template.get("metadata"), "the pod's metadata").get("labels"), "the pod's labels")
    return Workload(kind, namespace, held["Name"], labels, pod_labels, held, o)


# -- what is around it -------------------------------------------------------------------------------------------------


def selects(selector: Any, labels: Mapping[str, str], at: str) -> bool:
    s = _map(selector, at)
    for k, v in _strings(s.get("matchLabels"), at).items():
        if labels.get(k) != v:
            return False
    for e in _maps(s.get("matchExpressions"), at):
        key, op, values = _text(e.get("key"), at), _text(e.get("operator"), at), _texts(e.get("values"), at)
        if op == "In":
            good = labels.get(key) in values
        elif op == "NotIn":
            good = labels.get(key) not in values
        elif op == "Exists":
            good = key in labels
        elif op == "DoesNotExist":
            good = key not in labels
        else:
            raise Unreadable(f"{at} has an operator Kubernetes does not know")
        if not good:
            return False
    return True


_WRITES = frozenset({"*", "create", "bind", "patch", "update", "delete", "deletecollection"})


def _role_level(rules: Any, at: str) -> int:
    """How much a role lets somebody do, as StackRox grades it: 0 nothing, 1 get or watch, 2 list, 3 write, 4 all.

    It looks at the verbs alone but for the last grade, so a role on one harmless resource counts like one on Secrets.
    """
    best = 0
    for r in _maps(rules, at):
        verbs, groups = set(_texts(r.get("verbs"), at)), set(_texts(r.get("apiGroups"), at))
        if "*" in verbs and "*" in _texts(r.get("resources"), at) and groups & {"", "*"}:
            level = 4
        elif verbs & _WRITES:
            level = 3
        elif "list" in verbs:
            level = 2
        elif verbs & {"get", "watch"}:
            level = 1
        else:
            level = 0
        best = max(best, level)
    return best


_CLUSTER = ("NONE", "ELEVATED_CLUSTER_WIDE", "ELEVATED_CLUSTER_WIDE", "ELEVATED_CLUSTER_WIDE", "CLUSTER_ADMIN")
_IN_NAMESPACE = ("NONE", "DEFAULT", "ELEVATED_IN_NAMESPACE", "ELEVATED_IN_NAMESPACE", "ELEVATED_IN_NAMESPACE")


@dataclass
class World:
    """The workloads of the input, with what the other objects of it say of them."""

    workloads: list[Workload] = field(default_factory=list)
    #: (object, why): what could not be read, and about which nothing is said.
    unread: list[tuple[str, str]] = field(default_factory=list)
    #: Bindings that name a role which is not among the files.
    dangling: list[str] = field(default_factory=list)
    spaces: dict[str, dict[str, str]] = field(default_factory=dict)
    #: Objects that belong to a workload StackRox watches, and are looked at through it.
    owned: int = 0
    #: Objects of kinds that no policy is asked about.
    others: int = 0
    counts: dict[str, int] = field(default_factory=dict)

    def place(self, w: Workload, cluster: str = "") -> eng.Place:
        return eng.Place(w.kind, w.namespace, w.name, w.labels, self.spaces.get(w.namespace), cluster)


def _named(o: Any) -> str:
    meta = o.get("metadata") if isinstance(o, dict) else None
    meta = meta if isinstance(meta, dict) else {}
    kind = o.get("kind") if isinstance(o, dict) else None
    return "/".join(str(x)[:253] for x in (kind or "?", meta.get("namespace"), meta.get("name")) if x)


def _space(meta: Obj) -> str:
    return _text(meta.get("namespace"), "metadata.namespace") or "default"


def _service_ports(s: Obj, routes: Iterable[Obj]) -> list[tuple[str | int, str, int, int]]:
    """(the pod's port, the protocol, how far it is exposed, the node's port) for a Service and the Routes to it."""
    spec = _map(s.get("spec"), "spec")
    kind = _text(spec.get("type"), "spec.type") or "ClusterIP"
    if kind == "ExternalName":
        return []
    levels = eng.ENUMS["exposure"]
    level = levels.index({"NodePort": "NODE", "LoadBalancer": "EXTERNAL"}.get(kind, "INTERNAL"))
    ports = [_map(p, "spec.ports") for p in _seq(spec.get("ports"), "spec.ports")]

    def entry(p: Obj, how: int) -> tuple[str | int, str, int, int]:
        target = p.get("targetPort")
        if target is not None and not isinstance(target, str):
            target = _whole(target, "targetPort")
        if target in (None, 0, ""):
            target = _whole(p.get("port"), "port")
        return target, _text(p.get("protocol"), "protocol") or "TCP", how, _whole(p.get("nodePort"), "nodePort")

    out = [entry(p, level) for p in ports]
    for r in routes:
        port = _map(r.get("spec"), "spec").get("port")
        if port is None:
            out += [entry(p, levels.index("ROUTE")) for p in ports]
            continue
        want = _map(port, "spec.port").get("targetPort")
        for p in ports:
            if (p.get("name") or "") == want if isinstance(want, str) else p.get("port") == want:
                out.append(entry(p, levels.index("ROUTE")))
                break
    return out


def _expose(w: Workload, entries: Iterable[tuple[str | int, str, int, int]]) -> None:
    ports: list[Obj] = w.held["Ports"]
    for target, protocol, level, node in entries:
        key = "Name" if isinstance(target, str) else "ContainerPort"
        # Where two containers give the same port, StackRox keeps the last one.
        p = next((x for x in reversed(ports) if x[key] == target and x["Protocol"] == protocol), None)
        if p is None:
            if isinstance(target, str):
                continue
            p = {"Name": "", "ContainerPort": target, "Protocol": protocol, "ExposureInfos": []}
            ports.append(p)
        p["ExposureInfos"].append({"Level": level, "NodePort": node})


def _policy_types(spec: Obj) -> set[str]:
    given = spec.get("policyTypes")
    if given is not None:
        return set(_texts(given, "spec.policyTypes"))
    return {"Ingress"} | ({"Egress"} if spec.get("egress") is not None else set())


def world(objects: Iterable[Any]) -> World:
    out = World()
    around: dict[str, list[Obj]] = {k: [] for k in AROUND}
    seen: set[tuple[str, str, str]] = set()
    waiting: list[Obj] = []
    there: set[tuple[str, str, str]] = set()
    for o in objects:
        kind = kind_of(o)
        if not kind:
            why = _passed_over(o)
            if why:
                out.unread.append((_named(o), why))
            else:
                out.others += 1
            continue
        there.add((kind, _spot(o), _spot(o, "name")))
        out.counts[kind] = out.counts.get(kind, 0) + 1
        if kind in AROUND:
            around[kind].append(o)
            continue
        try:
            w = workload(o)
        except Unreadable as exc:
            out.unread.append((_named(o), str(exc)))
            continue
        if w is None:
            out.owned += 1
            waiting.append(o)
            continue
        key = (w.kind, w.namespace, w.name)
        if key in seen:
            out.unread.append((_named(o), "the same workload is in the input twice, and the two may differ"))
        seen.add(key)
        out.workloads.append(w)
    for o in waiting:
        gone = [r for r in _owners(o) if (r[0], _spot(o), r[1]) not in there]
        if gone:
            out.unread.append((_named(o), f"it names {gone[0][0]}/{gone[0][1]} as its owner, which is not in the "
                               "input: StackRox looks at the owner and not at this"))  # fmt: skip
    for kind in ("Namespace", "Service", "NetworkPolicy"):
        for o in around[kind]:
            try:
                _apply(kind, o, around, out)
            except Unreadable as exc:
                out.unread.append((_named(o), str(exc)))
    _levels(around, out)
    return out


def _spot(o: Obj, what: str = "namespace") -> str:
    meta = o.get("metadata")
    held = meta.get(what) if isinstance(meta, dict) else None
    return held if isinstance(held, str) and held else "default" if what == "namespace" else ""


def _passed_over(o: Any) -> str:
    """Why an object that no policy is asked about is one that somebody would expect an answer for."""
    if not isinstance(o, dict):
        return "it is no Kubernetes object" if o is not None else ""
    if not isinstance(o.get("kind"), str) or not isinstance(o.get("apiVersion"), str):
        return "it has no kind or no apiVersion"
    if any(o["kind"].lower() == k.lower() for k in _GROUPS):
        return f"{o['apiVersion'][:60]} {o['kind'][:60]} is not a kind StackRox watches"
    at: Any = o.get("spec")
    for step in ("jobTemplate", "spec", "template", "spec"):
        if isinstance(at, dict) and isinstance(at.get(step), dict):
            at = at[step]
    if isinstance(at, dict) and isinstance(at.get("containers"), list):
        return f"a {o['kind'][:60]} holds containers and StackRox does not watch the kind, only what it makes"
    return ""


def _apply(kind: str, o: Obj, around: Mapping[str, list[Obj]], out: World) -> None:
    meta, spec = _map(o.get("metadata"), "metadata"), _map(o.get("spec"), "spec")
    name = _text(meta.get("name"), "metadata.name")
    if kind == "Namespace":
        labels = _strings(meta.get("labels"), "metadata.labels")
        out.spaces[name] = {"kubernetes.io/metadata.name": name, **labels}
        return
    space = _space(meta)
    if kind == "NetworkPolicy":
        types = _policy_types(spec)
        for w in out.workloads:
            if w.namespace == space and selects(spec.get("podSelector"), w.pod_labels, "spec.podSelector"):
                applied = w.held["NetworkPoliciesApplied"]
                applied["HasIngressNetworkPolicy"] |= "Ingress" in types
                applied["HasEgressNetworkPolicy"] |= "Egress" in types
        return
    selector = _strings(spec.get("selector"), "spec.selector")
    if not selector:
        return
    routes = []
    for r in around["Route"]:
        to = _map(_map(r.get("spec"), "spec").get("to"), "spec.to")
        if _space(_map(r.get("metadata"), "metadata")) == space and to.get("name") == name and to.get("kind") in (
            None, "", "Service"):  # fmt: skip
            routes.append(r)
    entries = _service_ports(o, routes)
    for w in out.workloads:
        if w.namespace == space and all(w.pod_labels.get(k) == v for k, v in selector.items()):
            _expose(w, entries)


def _levels(around: Mapping[str, list[Obj]], out: World) -> None:
    roles: dict[tuple[str, str], int] = {}
    for kind in ("Role", "ClusterRole"):
        for o in around[kind]:
            try:
                meta = _map(o.get("metadata"), "metadata")
                key = ("" if kind == "ClusterRole" else _space(meta), _text(meta.get("name"), "metadata.name"))
                roles[key] = _role_level(o.get("rules"), "rules")
            except Unreadable as exc:
                out.unread.append((_named(o), str(exc)))
    order = eng.ENUMS["permission"]
    level: dict[tuple[str, str], int] = {}
    #: Accounts bound to a role that is not in the input, so that what they hold is not all known.
    unknown: set[tuple[Any, Any]] = set()
    for kind in ("RoleBinding", "ClusterRoleBinding"):
        for o in around[kind]:
            try:
                meta, ref = _map(o.get("metadata"), "metadata"), _map(o.get("roleRef"), "roleRef")
                wide = kind == "ClusterRoleBinding"
                space = "" if wide or ref.get("kind") == "ClusterRole" else _space(meta)
                found = roles.get((space, _text(ref.get("name"), "roleRef.name")))
                if found is None and ref.get("kind") == "ClusterRole" and ref.get("name") == "cluster-admin":
                    found = 4  # Every cluster has it
                if found is None:
                    out.dangling.append(_named(o))
                    unknown |= {(s.get("namespace"), s.get("name")) for s in _maps(o.get("subjects"), "subjects")
                                if s.get("kind") == "ServiceAccount"}  # fmt: skip
                    continue
                grade = order.index((_CLUSTER if wide else _IN_NAMESPACE)[found])
                for s in _maps(o.get("subjects"), "subjects"):
                    if s.get("kind") == "ServiceAccount":
                        who = (_text(s.get("namespace"), "subjects"), _text(s.get("name"), "subjects"))
                        level[who] = max(level.get(who, 0), grade)
            except Unreadable as exc:
                out.unread.append((_named(o), str(exc)))
    for w in out.workloads:
        got = level.get((w.namespace, w.held["ServiceAccount"]), 0)
        w.held["ServiceAccountPermissionLevel"] = max(got, order.index("NONE"))
        w.held["PermissionsWhole"] = (w.namespace, w.held["ServiceAccount"]) not in unknown


# -- a request ---------------------------------------------------------------------------------------------------------

_AUDITED = {
    "secrets": "SECRETS", "configmaps": "CONFIGMAPS", "clusterroles": "CLUSTER_ROLES",
    "clusterrolebindings": "CLUSTER_ROLE_BINDINGS", "networkpolicies": "NETWORK_POLICIES",
    "securitycontextconstraints": "SECURITY_CONTEXT_CONSTRAINTS", "egressfirewalls": "EGRESS_FIREWALLS",
}  # fmt: skip
_CONNECT = {"exec": "PODS_EXEC", "attach": "PODS_ATTACH", "portforward": "PODS_PORTFORWARD"}


def _user(u: Any) -> Obj:
    o = u if isinstance(u, dict) else {}
    name, groups = o.get("username"), o.get("groups")
    return {
        "Username": name if isinstance(name, str) else "",
        "Groups": [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else [],
    }


#: What StackRox's reader of the audit log leaves out, so that no policy of it can ever fire on it.
_UNSENT = {"SECRETS": {"LIST", "WATCH"}, "CONFIGMAPS": {"LIST", "WATCH"}}


def request(e: Obj) -> tuple[str, Obj] | None:
    """A line of the audit log as StackRox takes it: ``audit`` for its policies on the audit log, ``kube`` for an exec,
    an attach or a port-forward, which StackRox hears of from its admission webhook, ``unsent`` for a request on one of
    its resources that its reader drops before any policy is asked. None for what no policy can be about.

    The webhook is told of the user that was acted as, and not of who acted as him: so is a policy on an exec.
    """
    ref = e.get("objectRef")
    ref = ref if isinstance(ref, dict) else {}
    resource, sub, verb = ref.get("resource"), ref.get("subresource") or "", e.get("verb")
    if not isinstance(resource, str) or not isinstance(sub, str) or not isinstance(verb, str):
        return None
    name, space = ref.get("name"), ref.get("namespace")
    named = {"Name": name if isinstance(name, str) else "", "Namespace": space if isinstance(space, str) else ""}
    if resource == "pods" and sub in _CONNECT:
        if verb.lower() not in ("create", "get", "connect"):
            return None
        return "kube", {
            "ApiVerb": 1,
            "Object": {**named, "Resource": eng.ENUMS["resource"].index(_CONNECT[sub])},
            "User": _user(e.get("impersonatedUser") or e.get("user")),
        }
    if resource not in _AUDITED:
        return None
    verbs = eng.ENUMS["verb"]
    word = _AUDITED[resource]
    unsent = verb.upper() in _UNSENT.get(word, {"LIST", "WATCH", "GET"})
    ips = e.get("sourceIPs")
    agent = e.get("userAgent")
    return "unsent" if unsent else "audit", {
        "ApiVerb": verbs.index(verb.upper()) if verb.upper() in verbs else 0,
        "Object": {**named, "Resource": eng.ENUMS["resource"].index(word)},
        "User": _user(e.get("user")),
        "ImpersonatedEventResult": {"IsImpersonatedUser": e.get("impersonatedUser") is not None},
        "SourceIps": [x for x in ips if isinstance(x, str)] if isinstance(ips, list) else [],
        "UserAgent": agent if isinstance(agent, str) else "",
    }


def with_process(held: Obj, container: str, process: Obj) -> Obj | None:
    """The workload with one process in the container that ran it, or None where it has no container of that name."""
    containers = held["Containers"]
    at = next((i for i, c in enumerate(containers) if c["Name"] == container), None)
    if at is None:
        return None
    return {**held, "Containers": [{**c, "ProcessIndicator": process} if i == at else c
                                   for i, c in enumerate(containers)]}  # fmt: skip
