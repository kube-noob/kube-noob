"""Kyverno's ``validate.podSecurity``, written as CEL (G661).

Such a rule holds pods to the Pod Security Standards and leaves out what its ``exclude`` names: a control, for some
images, in one field, with some values. Kubernetes' own admission for the standards is a label on a namespace and leaves
out neither. Each control becomes a variable of the policy that is true where a violation of it is left.

What a rule does is read from Kyverno 1.19.2 (``pkg/pss``) and from the fork of ``k8s.io/pod-security-admission`` it is
built with, and held to its command line by ``scripts/kyverno_parity.py``. Where the two differ from the published
standards, this follows Kyverno:

- A control applies in every version, also in those before the one it came with: Kyverno takes a control's oldest form
  where none is as old as the version asked for. At ``v1.19`` a pod must drop all capabilities, which the standards ask
  from 1.22 on.
- Only ``baseline`` is less than everything. ``privileged``, or no level, is held to every control of ``restricted``.
- An exclude takes out as many violations of one field as it finds itself, and not those it finds: the first of the
  field goes. Two excludes that both name one sysctl take out that one and another.
- An exclude without images is asked of the pod with one container that sets nothing in place of its own. So for
  ``Seccomp`` and ``Running as Non-root`` it also takes out one of the containers that set nothing: the first.
- The host of a probe or of a lifecycle hook belongs to no control a policy can name, so nothing leaves it out.
- For a CronJob the annotations are those of its job template, and not those of its pods.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from kube_noob import kyverno_compile as kc

Obj = kc.Obj
#: The versions of the standards Kyverno 1.19's own definition of a policy lists, beside `latest`.
OLDEST, NEWEST = 19, 32
_VERSION = re.compile(r"v1\.(0|[1-9][0-9]{0,8})\Z")
CONTROLS = (
    "HostProcess", "Host Namespaces", "Privileged Containers", "Capabilities", "HostPath Volumes", "Host Ports",
    "AppArmor", "SELinux", "/proc Mount Type", "Seccomp", "Sysctls", "Volume Types", "Privilege Escalation",
    "Running as Non-root", "Running as Non-root user",
)  # fmt: skip
#: Kyverno takes an exclude of these only with images, and of those only without.
OF_CONTAINERS = {"Capabilities", "Privileged Containers", "Host Ports", "/proc Mount Type", "Privilege Escalation"}
OF_PODS = {"Host Namespaces", "HostPath Volumes", "Sysctls", "Volume Types"}
#: Kyverno takes no exclude of these at the level baseline, which does not have them.
OF_RESTRICTED = {"Volume Types", "Privilege Escalation", "Running as Non-root", "Running as Non-root user"}
#: The lists of containers, in the order Kyverno goes through them.
LISTS = ("initContainers", "containers", "ephemeralContainers")
#: Kyverno finds the pod in an object of one of these kinds, whatever its API group, and ends in an error for others.
TEMPLATED = ("DaemonSet", "Deployment", "Job", "StatefulSet", "ReplicaSet", "ReplicationController")

BASELINE_CAPABILITIES = (
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP",
    "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
)  # fmt: skip
SYSCTLS = (
    (0, ("kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies",
         "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start")),
    (27, ("net.ipv4.ip_local_reserved_ports",)),
    (29, ("net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
          "net.ipv4.tcp_keepalive_probes")),
    (32, ("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem")),
)  # fmt: skip
SELINUX_TYPES = ((0, ("", "container_t", "container_init_t", "container_kvm_t")), (31, ("container_engine_t",)))
ALLOWED_VOLUMES = (
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret",
)  # fmt: skip
#: The other sources of a volume, in the order Kyverno looks for them: the first it finds is the one it reports.
OTHER_VOLUMES = (
    "hostPath", "gcePersistentDisk", "awsElasticBlockStore", "gitRepo", "nfs", "iscsi", "glusterfs", "rbd",
    "flexVolume", "cinder", "cephfs", "flocker", "fc", "azureFile", "vsphereVolume", "quobyte", "azureDisk",
    "photonPersistentDisk", "portworxVolume", "scaleIO", "storageos",
)  # fmt: skip
PROFILES = ("RuntimeDefault", "Localhost")
APPARMOR = "container.apparmor.security.beta.kubernetes.io/"
SECCOMP_POD = "seccomp.security.alpha.kubernetes.io/pod"
SECCOMP_CONTAINER = "container.seccomp.security.alpha.kubernetes.io/"

#: What Kyverno calls each control in its message. The names are those of the policy's variables.
REASONS = {
    "privileged": "privileged",
    "hostPorts": "hostPort",
    "procMount": "procMount",
    "capabilitiesBaseline": "non-default capabilities",
    "windowsHostProcess": "hostProcess",
    "seLinuxOptions": "seLinuxOptions",
    "hostNamespaces": "host namespaces",
    "hostPathVolumes": "hostPath volumes",
    "sysctls": "forbidden sysctls",
    "appArmorProfile": "forbidden AppArmor profile",
    "seccompBaseline": "seccompProfile",
    "hostProbes": "probe or lifecycle host",
    "restrictedVolumes": "restricted volume types",
    "allowPrivilegeEscalation": "allowPrivilegeEscalation != false",
    "capabilitiesRestricted": "unrestricted capabilities",
    "runAsNonRoot": "runAsNonRoot != true",
    "runAsUser": "runAsUser=0",
    "seccompRestricted": "seccompProfile",
}


@dataclass
class Exclude:
    """One entry of ``exclude``. Without images it is about the pod, with images about the containers that have one."""

    at: int
    control: str
    images: tuple[str, ...]
    path: str
    values: tuple[str, ...]
    #: Whether some control has a violation this could take out.
    used: bool = False


@dataclass
class Standard:
    """The body of a ``podSecurity`` rule, read."""

    level: str
    version: str
    #: The minor version of the standards, or None for the latest.
    minor: int | None
    exclude: list[Exclude] = field(default_factory=list)

    @property
    def restricted(self) -> bool:
        return self.level != "baseline"

    def since(self, minor: int) -> bool:
        return self.minor is None or self.minor >= minor

    def of(self, control: str, images: bool) -> list[Exclude]:
        return [e for e in self.exclude if e.control == control and bool(e.images) == images]


def _texts(entry: Obj, key: str) -> tuple[str, ...]:
    said = entry.get(key)
    if said is None:
        return ()
    if not isinstance(said, list) or not all(isinstance(v, str) for v in said):
        raise kc.Refused(f"a podSecurity exclude whose {key} is no list of texts, which Kyverno does not take")
    return tuple(said)


def read(body: object) -> Standard:
    """What the rule asks for. What Kyverno's definition of a policy, or its own check of one, does not take is refused
    here with the reason: no cluster ever ran it."""
    if not isinstance(body, dict):
        raise kc.Refused("a podSecurity that is no map, which Kyverno does not take")
    unknown = sorted(set(map(str, body)) - {"level", "version", "exclude"})
    if unknown:
        raise kc.Refused(f"a podSecurity with {unknown[0]!r}, which Kyverno does not take")
    level, version, exclude = body.get("level"), body.get("version"), body.get("exclude")
    if level is None and version is None and exclude is None:
        raise kc.Refused("a podSecurity with nothing in it, which Kyverno holds no pod to")
    if level is not None and level not in {"privileged", "baseline", "restricted"}:
        raise kc.Refused(f"the podSecurity level {str(level)[:40]!r}, which Kyverno does not take")
    found = _VERSION.match(version) if isinstance(version, str) else None
    if version is not None and version != "latest" and not found:
        raise kc.Refused(f"the podSecurity version {str(version)[:40]!r}, which Kyverno does not take")
    if exclude is not None and not isinstance(exclude, list):
        raise kc.Refused("a podSecurity exclude that is no list, which Kyverno does not take")
    out = Standard(str(level or ""), str(version or ""), int(found[1]) if found else None)
    for i, entry in enumerate(exclude or [], 1):
        out.exclude.append(_exclude(i, entry, out))
    return out


def _exclude(at: int, entry: object, of: Standard) -> Exclude:
    if not isinstance(entry, dict):
        raise kc.Refused("a podSecurity exclude that is no map, which Kyverno does not take")
    unknown = sorted(set(map(str, entry)) - {"controlName", "images", "restrictedField", "values"})
    if unknown:
        raise kc.Refused(f"a podSecurity exclude with {unknown[0]!r}, which Kyverno does not take")
    control, path = entry.get("controlName"), entry.get("restrictedField")
    if control not in CONTROLS:
        raise kc.Refused(f"a podSecurity exclude of the control {str(control)[:60]!r}, which Kyverno does not know")
    if path is not None and not isinstance(path, str):
        raise kc.Refused("a podSecurity exclude whose restrictedField is no text, which Kyverno does not take")
    e = Exclude(at, str(control), _texts(entry, "images"), path or "", _texts(entry, "values"))
    if e.control in OF_CONTAINERS and not e.images:
        raise kc.Refused(f"a podSecurity exclude of {e.control} without images, which Kyverno does not take")
    if e.control in OF_PODS and e.images:
        raise kc.Refused(f"a podSecurity exclude of {e.control} with images, which Kyverno does not take")
    if e.path and not e.values:
        raise kc.Refused("a podSecurity exclude with a restrictedField and no values, which Kyverno does not take")
    if e.values and not e.path:
        raise kc.Refused("a podSecurity exclude with values and no restrictedField, which Kyverno does not take")
    if of.level == "baseline" and e.control in OF_RESTRICTED:
        raise kc.Refused(
            f"a podSecurity exclude of {e.control} at the level baseline, which does not have that control and which "
            "Kyverno does not take"
        )
    return e


# -- CEL, written ------------------------------------------------------------------------------------------------------


def _set(m: str, key: str) -> str:
    """The key is there and is not null, which to Kyverno is the same as not there."""
    return f"{m}.?{key}.orValue(null) != null"


def _unset(m: str, key: str) -> str:
    return f"{m}.?{key}.orValue(null) == null"


def _group(term: str) -> str:
    return f"({term})" if " || " in term or " ? " in term else term


def _and(*terms: str) -> str:
    kept = [t for t in terms if t != "true"]
    if "false" in kept:
        return "false"
    return " && ".join(map(_group, kept)) or "true"


def _or(terms: Iterable[str]) -> str:
    kept = [t for t in terms if t != "false"]
    if "true" in kept:
        return "true"
    return " || ".join(kept) or "false"


def _not(term: str) -> str:
    return {"true": "false", "false": "true"}.get(term, f"!({term})")


def _listed(texts: Iterable[str]) -> str:
    return "[" + ", ".join(kc.q(t) for t in texts) + "]"


def _among(patterns: Sequence[str], v: str) -> str:
    """``wildcard.CheckPatterns``: whether a text fits one of the patterns."""
    if "*" in patterns:
        return "true"
    plain = list(dict.fromkeys(p for p in patterns if "*" not in p and "?" not in p))
    wild = dict.fromkeys(p for p in patterns if "*" in p or "?" in p)
    same = [f"{v} == {kc.q(plain[0])}" if len(plain) == 1 else f"{v} in {_listed(plain)}"] if plain else []
    return _or([*same, *(kc.wildcard(p, v) for p in wild)])


def _fits(patterns: Sequence[str], text: str) -> bool:
    return any(kc._wildcard_matches(p, text) for p in patterns)


def _left(items: str, x: str, bad: str, taken: Sequence[str]) -> str:
    """Whether a violation of one field is left in a list, where each of ``taken`` says what one exclude finds.

    One exclude takes out what it finds. Several take out as many as they find together, and a violation two of them
    find is counted twice, as Kyverno does."""
    taken = [t for t in taken if t != "false"]
    if "true" in taken:
        return "false"
    if len(taken) < 2:
        return f"{items}.exists({x}, {_and(bad, _not(taken[0]) if taken else 'true')})"
    found = " + ".join(f"size({items}.filter({x}, {_and(bad, t)}))" for t in taken)
    return f"size({items}.filter({x}, {bad})) > {found}"


# -- the types of what is read -----------------------------------------------------------------------------------------


def _held(keys: Sequence[str], m: str, k: str, test: Callable[[str], str]) -> str:
    """Each of these keys that a map has, and that is not null, passes the test."""
    v = f"{m}[{k}]"
    return f"{_listed(keys)}.all({k}, !({k} in {m}) || {v} == null || {_group(test(v))})"


def _text(v: str) -> str:
    return f"type({v}) == string"


def _flag(v: str) -> str:
    return f"type({v}) == bool"


def _whole(v: str) -> str:
    return f"type({v}) == int || (type({v}) == double && {v} == double(int({v})))"


def _port(v: str) -> str:
    return f"({_whole(v)}) && {v} >= -2147483648 && {v} <= 2147483647"


def _map(*within: Callable[[str], str]) -> Callable[[str], str]:
    return lambda v: _and(f"type({v}) == map", *(w(v) for w in within))


def _list(x: str, *within: Callable[[str], str], of: str = "map") -> Callable[[str], str]:
    """A list whose items are all of a type. An item that is null is to Kyverno one with nothing in it, which no API
    server stores: it is refused on purpose."""

    def test(v: str) -> str:
        item = _and(f"type({x}) == {of}", *(w(x) for w in within))
        return f"type({v}) == list && {v}.all({x}, {x} == null ? {kc.UNDECIDED} : ({item}))"

    return test


def _keys(keys: Sequence[str], k: str, test: Callable[[str], str]) -> Callable[[str], str]:
    return lambda m: _held(keys, m, k, test)


def _context(container: bool) -> Callable[[str], str]:
    options = _map(_keys(["type", "user", "role"], "j", _text))
    parts = [
        _keys(["seccompProfile", "appArmorProfile", "seLinuxOptions"], "k", options),
        _keys(["windowsOptions"], "k", _map(_keys(["hostProcess"], "j", _flag))),
        _keys(["runAsNonRoot", *(["privileged", "allowPrivilegeEscalation"] if container else [])], "k", _flag),
        _keys(["runAsUser"], "k", _whole),
    ]
    if container:
        parts.append(_keys(["procMount"], "k", _text))
        parts.append(_keys(["capabilities"], "k", _map(_keys(["add", "drop"], "j", _list("x", of="string")))))
    else:
        parts.append(_keys(["sysctls"], "k", _list("x", _keys(["name"], "j", _text))))
    return _map(*parts)


def _handler(k: str) -> Callable[[str], str]:
    return _map(_keys(["httpGet", "tcpSocket"], k, _map(_keys(["host"], f"{k}h", _text))))


def typed(spec: str, annotations: str) -> str:
    """Every field the controls read is of the type Kubernetes has for it. Where one is not, Kyverno cannot read the
    object, and its rule ends in an error at every level."""
    container = _map(
        _keys(["name", "image"], "k", _text),
        _keys(["securityContext"], "s", _context(True)),
        _keys(["ports"], "k", _list("p", _keys(["hostPort"], "j", _port))),
        _keys(["livenessProbe", "readinessProbe", "startupProbe"], "k", _handler("j")),
        _keys(["lifecycle"], "k", _map(_keys(["postStart", "preStop"], "j", _handler("i")))),
    )
    volume = (
        _keys(["name"], "j", _text),
        _keys([*ALLOWED_VOLUMES, *OTHER_VOLUMES], "j", _map()),
        _keys(["hostPath"], "j", _map(_keys(["path"], "i", _text))),
    )

    def containers(v: str) -> str:
        return f"type({v}) == list && {v}.all(c, c == null ? {kc.UNDECIDED} : ({container('c')}))"

    return _and(
        f"type({spec}) == map",
        _held(["hostNetwork", "hostPID", "hostIPC", "hostUsers"], spec, "k", _flag),
        _held(["os"], spec, "k", _map(_keys(["name"], "j", _text))),
        _held(["securityContext"], spec, "s", _context(False)),
        _held(["volumes"], spec, "k", _list("v", *volume)),
        _held(LISTS, spec, "l", containers),
        f"type({annotations}) == map",
        f"{annotations}.all(k, {annotations}[k] == null || type({annotations}[k]) == string)",
    )


# -- where the pod is --------------------------------------------------------------------------------------------------


def _path(root: str, *keys: str) -> str:
    """What is under a path: an empty map for what is not there or null, and what has the wrong type as it is, for
    `typed` to find."""
    made = f"({_set(root, keys[0])} ? {root}.{keys[0]} : {{}})"
    for i, key in enumerate(keys[1:]):
        o = f"o{i}"
        made = f"[{made}].map({o}, type({o}) == map ? ({_set(o, key)} ? {o}.{key} : {{}}) : {o})[0]"
    return made


def _kinds(rule: Obj) -> set[str]:
    """The kinds an object the rule is held to can be of, or none where that is open."""
    out: set[str] = set()
    for text in kc._kinds(rule):
        _, _, kind, part = kc.parse_kind(text)
        if part or kind not in {"Pod", "CronJob", *TEMPLATED}:
            return set()
        out.add(kind)
    return out


def _of_the_pod(rule: Obj, root: str) -> tuple[str, str]:
    """CEL for the spec of the pod in an object, and for its annotations: a text where the kind has no pod."""
    pod = _path(root, "spec"), _path(root, "metadata", "annotations")
    template = _path(root, "spec", "template", "spec"), _path(root, "spec", "template", "metadata", "annotations")
    cron = (
        _path(root, "spec", "jobTemplate", "spec", "template", "spec"),
        _path(root, "spec", "jobTemplate", "metadata", "annotations"),
    )
    kinds = _kinds(rule)
    if kinds == {"Pod"}:
        return pod
    if kinds == {"CronJob"}:
        return cron
    if kinds and kinds <= set(TEMPLATED):
        return template
    kind = f"{root}.kind"
    spec, annotations = (
        f'({kind} == "Pod" ? {a} : ({kind} == "CronJob" ? {b} : ({kind} in {_listed(TEMPLATED)} ? {c} : "")))'
        for a, b, c in zip(pod, cron, template, strict=True)
    )
    return spec, annotations


def _containers(spec: str) -> str:
    def of(where: str) -> str:
        image = f'({_set("c", "image")} ? c.image : "")'
        context = f"({_set('c', 'securityContext')} ? c.securityContext : {{}})"
        made = f'{{"at": dyn("{where}"), "image": dyn({image}), "context": dyn({context}), "spec": dyn(c)}}'
        return f"({_set(spec, where)} ? {spec}.{where}.map(c, {made}) : [])"

    return " + ".join(map(of, LISTS))


# -- the controls ------------------------------------------------------------------------------------------------------

#: What an exclude's `values` are held to: the one value Kyverno can report (empty where it reports none, which passes
#: whatever they say), or CEL for whether the value in the object fits them.
Value = str | Callable[[Sequence[str]], str]


def _empty_or(patterns: Sequence[str], v: str) -> str:
    """Kyverno holds an empty value to no pattern, and so it passes."""
    return _or([f'{v} == ""', _among(patterns, v)])


def _passes(e: Exclude, value: Value) -> str:
    if not e.values:
        return "true"
    if callable(value):
        return value(e.values)
    return "true" if value == "" or _fits(e.values, value) else "false"


class _Controls:
    """The controls of one rule for one object, each as CEL that is true where a violation is left.

    ``c`` is always a container, as the variable ``containers`` has it: the list it is in, its image, its
    securityContext or an empty one, and itself. An exclude takes out a violation where the text of its
    ``restrictedField`` is what Kyverno calls the field, with each number in it as a star."""

    def __init__(self, of: Standard, prefix: str, notes: list[str]) -> None:
        self.of = of
        self.notes = notes
        self.spec = f"variables.{prefix}podSpec"
        self.context = f"variables.{prefix}podContext"
        self.containers = f"variables.{prefix}containers"
        self.annotations = f"variables.{prefix}annotations"

    def written(self) -> dict[str, str]:
        made = {
            "privileged": self.privileged(),
            "hostPorts": self.host_ports(),
            "procMount": self.proc_mount(),
            "capabilitiesBaseline": self.capabilities_baseline(),
            "windowsHostProcess": self.host_process(),
            "seLinuxOptions": self.selinux(),
            "hostNamespaces": self.host_namespaces(),
            "hostPathVolumes": self.host_path_volumes(),
            "sysctls": self.sysctls(),
            "appArmorProfile": self.apparmor(),
            "seccompBaseline": self.seccomp_baseline(),
            "hostProbes": self.host_probes(),
        }
        if self.of.restricted:
            made |= {
                "restrictedVolumes": self.restricted_volumes(),
                "allowPrivilegeEscalation": self.escalation(),
                "capabilitiesRestricted": self.capabilities_restricted(),
                "runAsNonRoot": self.non_root(),
                "runAsUser": self.run_as_user(),
                "seccompRestricted": self.seccomp_restricted(),
            }
        return {name: cel for name, cel in made.items() if cel != "false"}

    def _pod(self, control: str, path: str, value: Value = "") -> list[str]:
        """For each exclude without images, whether it finds a violation of this field of the pod."""
        out = []
        for e in self.of.of(control, images=False):
            if e.path in {"", path}:
                found = _passes(e, value)
                e.used = e.used or found != "false"
                out.append(found)
        return out

    def _images(self, control: str, path: str, value: Value = "") -> list[str]:
        """For each exclude with images, whether it finds a violation of this field of the container ``c``."""
        out = []
        for e in self.of.of(control, images=True):
            at = [f'c.at == "{where}"' for where in LISTS if e.path == f"spec.{where}[*].{path}"]
            if at or not e.path:
                found = _and(*at, _among(e.images, "c.image"), _passes(e, value))
                e.used = e.used or found != "false"
                out.append(found)
        return out

    def _any_container(self, *bad: str) -> str:
        held = _or(bad)
        return "false" if held == "false" else f"{self.containers}.exists(c, {held})"

    def _unless(self, bad: str, taken: Iterable[str]) -> str:
        return _and(bad, _not(_or(taken)))

    def _unless_user_namespace(self, found: str) -> str:
        """From 1.35 on a pod with a user namespace of its own is let off."""
        return _and(f"{self.spec}.?hostUsers.orValue(true) != false", found) if self.of.since(35) else found

    def _unless_windows(self, found: str) -> str:
        """From 1.25 on a pod for Windows is let off what Windows does not have."""
        windows = f'{_set(self.spec, "os")} && {self.spec}.os.?name.orValue("") == "windows"'
        return _and(f"!({windows})", found) if self.of.since(25) else found

    # -- baseline

    def privileged(self) -> str:
        taken = self._images("Privileged Containers", "securityContext.privileged", "true")
        return self._any_container(self._unless("c.context.?privileged.orValue(false) == true", taken))

    def host_ports(self) -> str:
        bad = "p.?hostPort.orValue(0) != 0 && p.hostPort != null"
        taken = self._images("Host Ports", "ports[*].hostPort", lambda some: _among(some, "string(int(p.hostPort))"))
        return self._any_container(_and(_set("c.spec", "ports"), _left("c.spec.ports", "p", bad, taken)))

    def proc_mount(self) -> str:
        # The level restricted asks this twice under one name, once without the exception, and that one is enough.
        value = "c.context.procMount"
        taken = self._images("/proc Mount Type", "securityContext.procMount", lambda some: _empty_or(some, value))
        found = self._any_container(self._unless(_and(_set("c.context", "procMount"), f'{value} != "Default"'), taken))
        return found if self.of.restricted else self._unless_user_namespace(found)

    def capabilities_baseline(self) -> str:
        allowed, added = _listed(BASELINE_CAPABILITIES), "c.context.capabilities.add"

        def fits(some: Sequence[str]) -> str:
            return f"{added}.all(a, a in {allowed} || {_group(_among(some, 'a'))})"

        there = _and(_set("c.context", "capabilities"), _set("c.context.capabilities", "add"))
        taken = self._images("Capabilities", "securityContext.capabilities.add", fits)
        return self._any_container(self._unless(f"{there} && {added}.exists(a, !(a in {allowed}))", taken))

    def host_process(self) -> str:
        path = "securityContext.windowsOptions.hostProcess"

        def bad(m: str) -> str:
            return f"{_set(m, 'windowsOptions')} && {m}.windowsOptions.?hostProcess.orValue(false) == true"

        of_pod = self._unless(bad(self.context), self._pod("HostProcess", f"spec.{path}", "true"))
        return _or([
            of_pod,
            self._any_container(self._unless(bad("c.context"), self._images("HostProcess", path, "true"))),
        ])  # fmt: skip

    def selinux(self) -> str:
        types = _listed(t for since, some in SELINUX_TYPES if self.of.since(since) for t in some)

        def bad(m: str, part: str, taken: Callable[[str, str, Value], list[str]], at: str) -> str:
            v = f"{m}.seLinuxOptions.{part}"
            wrong = f"!({v} in {types})" if part == "type" else f'{v} != ""'
            found = taken("SELinux", f"{at}securityContext.seLinuxOptions.{part}", lambda some: _among(some, v))
            return self._unless(_and(_set(f"{m}.seLinuxOptions", part), wrong), found)

        def of(m: str, taken: Callable[[str, str, Value], list[str]], at: str) -> str:
            return _and(_set(m, "seLinuxOptions"), _or([bad(m, p, taken, at) for p in ("type", "user", "role")]))

        return _or([of(self.context, self._pod, "spec."), self._any_container(of("c.context", self._images, ""))])

    def host_namespaces(self) -> str:
        return _or([
            self._unless(f"{self.spec}.?{key}.orValue(false) == true",
                         self._pod("Host Namespaces", f"spec.{key}", "true"))
            for key in ("hostNetwork", "hostPID", "hostIPC")
        ])  # fmt: skip

    def host_path_volumes(self) -> str:
        def fits(some: Sequence[str]) -> str:
            return _or([_unset("v.hostPath", "path"), _empty_or(some, "v.hostPath.path")])

        taken = self._pod("HostPath Volumes", "spec.volumes[*].hostPath", fits)
        return _and(_set(self.spec, "volumes"), _left(f"{self.spec}.volumes", "v", _set("v", "hostPath"), taken))

    def sysctls(self) -> str:
        allowed = _listed(name for since, some in SYSCTLS if self.of.since(since) for name in some)

        def fits(some: Sequence[str]) -> str:
            return _or([_unset("s", "name"), _empty_or(some, "s.name")])

        taken = self._pod("Sysctls", "spec.securityContext.sysctls[*].name", fits)
        bad = f'!(s.?name.orValue("") in {allowed})'
        return _and(_set(self.context, "sysctls"), _left(f"{self.context}.sysctls", "s", bad, taken))

    def _profile(self, m: str, key: str) -> tuple[str, str, Callable[[Sequence[str]], str]]:
        """Of a seccomp or AppArmor profile: that there is one, that its type is one of the two, and whether its type
        fits some patterns."""

        def fits(some: Sequence[str]) -> str:
            return _or([_unset(f"{m}.{key}", "type"), _empty_or(some, f"{m}.{key}.type")])

        return _set(m, key), f'{m}.{key}.?type.orValue("") in {_listed(PROFILES)}', fits

    def _profiles(self, control: str, key: str) -> list[str]:
        """The profile of the pod, and those of its containers, that are set to something else than the two."""
        path = f"securityContext.{key}.type"
        there, good, fits = self._profile(self.context, key)
        of_pod = self._unless(_and(there, _not(good)), self._pod(control, f"spec.{path}", fits))
        there, good, fits = self._profile("c.context", key)
        return [of_pod, self._any_container(self._unless(_and(there, _not(good)), self._images(control, path, fits)))]

    def apparmor(self) -> str:
        """The annotations that came before the field are on the pod, for a container of any name."""
        v = f"{self.annotations}[k]"
        good = f'{v} == null || {v} in ["", "runtime/default"] || {v}.startsWith("localhost/")'
        bad = f"k.startsWith({kc.q(APPARMOR)}) && !({good})"
        named: dict[str, list[str]] = {}
        everything = False
        for e in self.of.of("AppArmor", images=False):
            key = _annotation(e.path)
            if key:
                named.setdefault(key, []).append(_among(e.values, v))
            everything = everything or not e.path
            e.used = e.used or bool(key) or not e.path
        annotated = []
        if not everything:
            # Kyverno counts what an exclude finds under each name of a field, so two excludes of one name are counted.
            alone = [_and(key, some[0]) for key, some in named.items() if len(some) == 1]
            counted = {key: some for key, some in named.items() if len(some) > 1}
            annotated.append(f"{self.annotations}.exists(k, {self._unless(bad, [*alone, *counted])})")
            annotated += [_left(self.annotations, "k", _and(bad, key), some) for key, some in counted.items()]
        return _or([*self._profiles("AppArmor", "appArmorProfile"), *annotated])

    def seccomp_baseline(self) -> str:
        if self.of.since(19):
            return _or(self._profiles("Seccomp", "seccompProfile"))
        # Two annotations came before the field. An exclude is asked of a pod without annotations, or with a container
        # that is called fake, so none takes out the annotation of a container of any other name.
        if any(not e.path for e in self.of.of("Seccomp", images=False)):
            self.notes.append(
                "a container called fake: this holds its seccomp annotation to the rule, Kyverno does not"
            )
        a, pod = self.annotations, kc.q(SECCOMP_POD)

        def bad(key: str) -> str:
            v = f"{a}[{key}]"
            good = f'{v} in ["runtime/default", "docker/default"] || {v}.startsWith("localhost/")'
            return f"{key} in {a} && ({v} == null || !({good}))"

        def fits(some: Sequence[str]) -> str:
            return _or([f"{a}[{pod}] == null", _empty_or(some, f"{a}[{pod}]")])

        of_pod = self._unless(bad(pod), self._pod("Seccomp", f"metadata.annotations[{SECCOMP_POD}]", fits))
        name = f'({_set("c.spec", "name")} ? c.spec.name : "")'
        return _or([of_pod, self._any_container(f"[{kc.q(SECCOMP_CONTAINER)} + {name}].exists(k, {bad('k')})")])

    def host_probes(self) -> str:
        def hosted(m: str, keys: Sequence[str]) -> str:
            host = f'{m}[k][j] != null && {m}[k][j].?host.orValue("") != "" && {m}[k][j].host != null'
            asked = f'["httpGet", "tcpSocket"].exists(j, j in {m}[k] && {host})'
            return f"{_listed(keys)}.exists(k, k in {m} && {m}[k] != null && {asked})"

        return self._any_container(
            hosted("c.spec", ["livenessProbe", "readinessProbe", "startupProbe"]),
            f"({_set('c.spec', 'lifecycle')} && {hosted('c.spec.lifecycle', ['postStart', 'preStop'])})",
        )

    # -- restricted

    def restricted_volumes(self) -> str:
        paths = {f"spec.volumes[*].{t}": t for t in (*OTHER_VOLUMES, "unknown")}
        excluded = self.of.of("Volume Types", images=False)
        for e in excluded:
            e.used = e.used or not e.path or e.path in paths
        if any(not e.path for e in excluded):
            return "false"
        types = [t for path, t in paths.items() if path in {e.path for e in excluded}]
        bad = f"!{_listed(ALLOWED_VOLUMES)}.exists(k, k in v && v[k] != null)"
        if types:
            found = f"{_listed(OTHER_VOLUMES)}.filter(k, k in v && v[k] != null)"
            bad += f' && !(({found} + ["unknown"])[0] in {_listed(types)})'
        return _and(_set(self.spec, "volumes"), f"{self.spec}.volumes.exists(v, {bad})")

    def escalation(self) -> str:
        def fits(some: Sequence[str]) -> str:
            # Kyverno reports a field that is not set as the text nil, and nothing for a container without a
            # securityContext.
            set_true = "c.context.?allowPrivilegeEscalation.orValue(false) == true"
            true, nil = _fits(some, "true"), _fits(some, "nil")
            by_value = "true" if true and nil else set_true if true else _not(set_true) if nil else "false"
            return _or([_unset("c.spec", "securityContext"), by_value])

        taken = self._images("Privilege Escalation", "securityContext.allowPrivilegeEscalation", fits)
        bad = "c.context.?allowPrivilegeEscalation.orValue(true) != false"
        return self._unless_windows(self._any_container(self._unless(bad, taken)))

    def capabilities_restricted(self) -> str:
        added, dropped = "c.context.capabilities.add", "c.context.capabilities.drop"
        there, path = _set("c.context", "capabilities"), "securityContext.capabilities"
        drops = _and(there, _set("c.context.capabilities", "drop"))
        adds = _and(there, _set("c.context.capabilities", "add"))

        def drops_fit(some: Sequence[str]) -> str:
            return f"!({drops}) || {dropped}.all(d, {_among(some, 'd')})"

        def adds_fit(some: Sequence[str]) -> str:
            return f'{added}.all(a, a == "NET_BIND_SERVICE" || {_group(_among(some, "a"))})'

        undropped = f'!({drops} && "ALL" in {dropped})'
        adding = f'{adds} && {added}.exists(a, a != "NET_BIND_SERVICE")'
        return self._unless_windows(
            self._any_container(
                self._unless(undropped, self._images("Capabilities", f"{path}.drop", drops_fit)),
                self._unless(adding, self._images("Capabilities", f"{path}.add", adds_fit)),
            )
        )

    def run_as_user(self) -> str:
        control, path = "Running as Non-root user", "securityContext.runAsUser"
        of_pod = self._unless(f"{self.context}.?runAsUser.orValue(1) == 0", self._pod(control, f"spec.{path}", "0"))
        of_container = self._unless("c.context.?runAsUser.orValue(1) == 0", self._images(control, path, "0"))
        return self._unless_user_namespace(_or([of_pod, self._any_container(of_container)]))

    def non_root(self) -> str:
        control, path = "Running as Non-root", "securityContext.runAsNonRoot"
        pod_no = f"{self.context}.?runAsNonRoot.orValue(true) == false"
        pod_yes = f"{self.context}.?runAsNonRoot.orValue(false) == true"
        no, silent = "c.context.?runAsNonRoot.orValue(true) == false", _unset("c.context", "runAsNonRoot")
        of_pod = self._unless(pod_no, self._pod(control, f"spec.{path}", "false"))
        left = _or([
            self._unless(no, self._images(control, path, "false")),
            self._unless(_and(silent, _not(pod_yes)), self._images(control, path)),
        ])  # fmt: skip
        taking, first = self._spare(control, path)
        if first:
            # In Kyverno's list the pod comes first, then the containers that say no, then those that say nothing. The
            # last of the list takes the place of what is taken out.
            listed = f"{self.containers}.filter(c, {no}) + {self.containers}.filter(c, {silent})"
            gone = 'l.filter(c, c.at == "containers")'
            earlier = [e for e in self.of.of(control, images=False) if e.at <= first]
            if any(not e.path or (e.path == f"spec.{path}" and _fits(e.values, "false")) for e in earlier):
                last = 'size(l) > 0 && l[size(l) - 1].at == "containers"'
                gone = f"({pod_no} && {last} ? [l[size(l) - 1]] : {gone})"
            found = self._but_one(left, pod_yes, f"[{listed}].map(l, {gone})[0]")
        else:
            found = self._but_some(left, pod_yes, taking)
        return self._unless_user_namespace(_or([of_pod, found]))

    def seccomp_restricted(self) -> str:
        control, path = "Seccomp", "securityContext.seccompProfile.type"
        pod_set, pod_good, pod_fits = self._profile(self.context, "seccompProfile")
        there, good, fits = self._profile("c.context", "seccompProfile")
        of_pod = self._unless(_and(pod_set, _not(pod_good)), self._pod(control, f"spec.{path}", pod_fits))
        wrong = _and(there, _not(good))
        # A container that sets nothing is only reported where nothing is set wrong, on the pod or on any container.
        silent = _and(
            _unset("c.context", "seccompProfile"),
            _unset(self.context, "seccompProfile"),
            _not(self._any_container(wrong)),
        )
        left = _or([
            self._unless(wrong, self._images(control, path, fits)),
            self._unless(silent, self._images(control, path)),
        ])  # fmt: skip
        taking, first = self._spare(control, path)
        if first:
            gone = f'{self.containers}.filter(c, c.at == "containers" && ({wrong} || {silent}))'
            found = self._but_one(left, pod_set, gone)
        else:
            found = self._but_some(left, pod_set, taking)
        return self._unless_windows(_or([of_pod, found]))

    # An exclude without images is asked of the pod with one container that sets nothing. That one is a violation too,
    # and for it goes the first container of the pod in Kyverno's list, whatever its image.

    def _spare(self, control: str, path: str) -> tuple[int, int]:
        """How many containers such excludes are sure to take out; or, where one of them comes before every exclude
        with images, its place. Which container it takes out then depends on their order, and whether that one is
        needed on the images."""
        without = [e for e in self.of.of(control, images=False) if e.path in {"", f"spec.containers[*].{path}"}]
        paths = {"", *(f"spec.{where}[*].{path}" for where in LISTS)}
        named = [e for e in self.of.of(control, images=True) if e.path in paths]
        for e in without:
            e.used = True
        if not without:
            return 0, 0
        self.notes.append(
            f"an exclude of {control} without images also lets one container through that does not set the field: "
            "Kyverno 1.19 does so, and so does this"
        )
        if not named or without[0].at > named[-1].at:
            return len(without), 0
        in_front = without[0].at < named[0].at
        if len(without) > 1 or not in_front:
            self.notes.append(
                f"the excludes of {control} with images and without come in an order where Kyverno may let through "
                "another container than is followed here: this refuses more"
            )
        return (0, without[0].at) if in_front else (len([e for e in without if e.at > named[-1].at]), 0)

    def _but_one(self, left: str, inactive: str, gone: str) -> str:
        """A violation is left beside the first container of the list ``gone``."""
        one = f"[{gone}].exists(g, size(g) > 0 && [g[0]].exists(c, {left}))"
        return f"size({self.containers}.filter(c, {left})) > ({inactive} ? 0 : ({one} ? 1 : 0))"

    def _but_some(self, left: str, inactive: str, taking: int) -> str:
        """More violations are left than such excludes take out, which take out none of initContainers."""
        if not taking:
            return self._any_container(left)
        here, c = _group(left), self.containers
        return _or([
            f'{c}.exists(c, c.at != "containers" && {here})',
            f'size({c}.filter(c, c.at == "containers" && {here})) > ({inactive} ? 0 : {taking})',
        ])  # fmt: skip


def _annotation(path: str) -> str:
    """CEL for whether the key ``k`` is the one a ``restrictedField`` names, or nothing where it names none: each
    number in a key is a star in Kyverno's name for it, so a name with a number is nobody's."""
    named = re.fullmatch(r"metadata\.annotations\[(.*)\]", path, re.DOTALL)
    if not named or re.search(r"[0-9]|\*\*", named[1]):
        return ""
    parts = [re.sub(r"[^A-Za-z]", lambda m: re.escape(m[0]), part) for part in named[1].split("*")]
    return f"k == {kc.q(named[1])}" if len(parts) == 1 else f"k.matches({kc.q('^' + '[0-9]+'.join(parts) + '$')})"


# -- the rule ----------------------------------------------------------------------------------------------------------


def eased(body: object, exception: Obj) -> Obj:
    """The body of the rule with what an exception leaves out as well: Kyverno takes those controls out of what the
    rule's own ``exclude`` has left (``ApplyPodSecurityExclusion``), one entry after the other."""
    of = body if isinstance(body, dict) else {}
    more = (exception.get("spec") or {}).get("podSecurity")
    if not isinstance(more, list):
        raise kc.Refused("an exception whose podSecurity is no list, which Kyverno does not take")
    return {**of, "exclude": [*(of.get("exclude") or []), *more]}


def status(body: object, rule: Obj, root: str, asked: list[tuple[str, str]], notes: list[str], also: str = "") -> str:
    """How the rule ends for the pod in ``root``, by the numbers of `kyverno_compile`. What it needs is put into
    ``asked``, the variables of the policy: where the pod is, whether its fields have the types they must, and each
    control. ``also`` begins the names of a second reading of the same pod."""
    of = read(body)
    prefix = also + ("old_" if root == "oldObject" else "")
    controls = _Controls(of, prefix, notes)
    spec, annotations = _of_the_pod(rule, root)
    asked += [
        (f"{prefix}podSpec", spec),
        (f"{prefix}annotations", annotations),
        (f"{prefix}typed", typed(controls.spec, controls.annotations)),
        (f"{prefix}podContext", f"{_set(controls.spec, 'securityContext')} ? {controls.spec}.securityContext : {{}}"),
        (f"{prefix}containers", _containers(controls.spec)),
    ]
    left = controls.written()
    asked += [(prefix + name, cel) for name, cel in left.items()]
    notes += _told(of)
    failed = " || ".join(f"variables.{prefix}{name}" for name in left)
    return f"(variables.{prefix}typed ? (({failed}) ? {kc.FAIL} : {kc.PASS}) : {kc.ERROR})"


def _told(of: Standard) -> list[str]:
    """What of Kyverno's reading somebody who knows the published standards would not expect."""
    out = []
    if of.level in {"", "privileged"}:
        said = "the level privileged" if of.level else "no level"
        out.append(f"{said}: Kyverno 1.19 holds a pod to every control of restricted then, and so does this")
    later = [("the host of a probe or a lifecycle hook", 34)]
    if of.restricted:
        later = [("allowPrivilegeEscalation", 8), ("a seccomp profile", 19), ("dropping all capabilities", 22),
                 ("runAsUser", 23), *later]  # fmt: skip
    early = [f"{what} (1.{since})" for what, since in later if not of.since(since)]
    if early:
        out.append(f"holds a pod to controls that came after {of.version}, as Kyverno 1.19 does: {', '.join(early)}")
    if of.minor is not None and not OLDEST <= of.minor <= NEWEST:
        out.append(
            f"Kyverno 1.19 takes the versions v1.{OLDEST} to v1.{NEWEST} and latest: {of.version} is read as its "
            "engine would read it"
        )
    out += [
        f"exclude {e.at} ({e.control}) leaves nothing out: no violation Kyverno reports has its field and values"
        for e in of.exclude
        if not e.used
    ]
    return out


def message(body: object, rule_name: str) -> str:
    """What Kyverno says before it names the controls."""
    of = read(body)
    return f"Validation rule '{rule_name}' failed. It violates PodSecurity \"{of.level}:{of.version}\""


def message_expression(said: str, variables: Iterable[str]) -> str:
    """Kyverno's message with the reason of each control that failed, or that no control was asked: the object could
    not be read, or a variable of the rule could not."""
    reasons = [
        f'(variables.{name} ? {kc.q(f"(Forbidden reason: {REASONS[name]})")} : "")'
        for name in variables
        if name in REASONS
    ]
    unread = kc.q("Kyverno has an error here: the object has no pod, or a field of it is not of its type")
    untold = kc.q("Kyverno has an error here: a variable of the rule, or of an exception, that it cannot work out")
    named = " + ".join([kc.q(f"{said}: "), *reasons])
    return f"!variables.typed ? {unread} : (variables.status == {kc.ERROR} ? {untold} : {named})"
