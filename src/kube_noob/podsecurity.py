"""Pod Security admission, as the API server decides it, for `kube-noob plan` (G631).

A namespace names a level in its labels, and the API server refuses every new pod that does not meet it. Pods that run
are left alone, and a Deployment is taken with no more than a warning. So a label that is too strict, or a template that
does not meet the one there is, shows when a pod is made: at the next restart, on the next node, or half way through a
rollout.

The rules are those of k8s.io/pod-security-admission/policy at v1.37, by the version from which each holds.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

Obj = dict[str, Any]

LEVELS = ("privileged", "baseline", "restricted")
PREFIX = "pod-security.kubernetes.io/"
ENFORCE, VERSION = f"{PREFIX}enforce", f"{PREFIX}enforce-version"
#: From these versions on something is decided another way.
CHANGES = (0, 8, 19, 22, 23, 25, 27, 29, 31, 32, 34, 35, 37)
#: The oldest API server this reckons with when no node says otherwise.
OLDEST = 29

_CAPABILITIES = frozenset({
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP",
    "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
})  # fmt: skip
_VOLUMES = frozenset({
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret",
})  # fmt: skip
_SYSCTLS = {
    0: {"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies",
        "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start"},
    27: {"net.ipv4.ip_local_reserved_ports"},
    29: {"net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
         "net.ipv4.tcp_keepalive_probes"},
    32: {"net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"},
    37: {"net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_notsent_lowat"},
}  # fmt: skip
_APPARMOR = "container.apparmor.security.beta.kubernetes.io/"
_SECCOMP = "seccomp.security.alpha.kubernetes.io/pod"
_SECCOMP_OF = "container.seccomp.security.alpha.kubernetes.io/"
_PROFILES = {"RuntimeDefault", "Localhost"}


@dataclass(frozen=True)
class Policy:
    """What a namespace enforces. ``minor`` is None for `latest`."""

    level: str = "privileged"
    minor: int | None = None

    def __str__(self) -> str:
        if self.level == "privileged":
            return self.level
        return f"{self.level}:{'latest' if self.minor is None else f'v1.{self.minor}'}"


def policy(labels: dict[str, str]) -> tuple[Policy, list[str]]:
    """The enforced policy, and what the API server refuses in the labels when they are new. A level it does not know
    counts as restricted, a version it does not know as latest."""
    wrong = []
    for mode in ("enforce", "audit", "warn"):
        level, version = labels.get(f"{PREFIX}{mode}"), labels.get(f"{PREFIX}{mode}-version")
        if level is not None and level not in LEVELS:
            wrong.append(f"{mode} must be privileged, baseline or restricted, and is {level[:40]!r}")
        if version is not None and version != "latest" and not re.fullmatch(r"v1\.(0|[1-9][0-9]*)", version):
            wrong.append(f'{mode}-version must be "latest" or "v1.x", and is {version[:40]!r}')
    level = labels.get(ENFORCE, "privileged")
    if level == "privileged":
        return Policy(), wrong  # whatever its version
    found = re.fullmatch(r"v1\.(0|[1-9][0-9]{0,5})", labels.get(VERSION, ""))
    return Policy(level if level in LEVELS else "restricted", int(found[1]) if found else None), wrong


def minors(p: Policy, oldest: int = OLDEST) -> list[int]:
    """The versions the rules may be of. `latest` is the version of the API server, which is not read, and one that is
    older than the version a namespace names takes its own."""
    servers = [oldest, *(c for c in CHANGES if c > oldest)]
    return sorted({v if p.minor is None else min(v, p.minor) for v in servers})


def violations(level: str, minor: int, metadata: Obj, spec: Obj) -> list[str]:
    """The rules of one level and version that a pod breaks, in the words the API server uses."""
    return [*_broken(level, minor, metadata, spec).values()]


def _broken(level: str, minor: int, metadata: Obj, spec: Obj) -> dict[str, str]:
    out = {}
    for name, of, since, until, check in _CHECKS:
        if (of == "baseline" or level == "restricted") and since <= minor < until:
            if of == "baseline" and level == "restricted" and minor >= _OVERRIDDEN.get(name, 10**9):
                continue
            if why := check(minor, metadata, spec):
                out[name] = why
    return out


@dataclass(frozen=True)
class _Breach:
    """One rule that a pod breaks. ``by`` is the container, or "" for the pod itself, ``of`` what it says there, and
    ``silent`` that it breaks the rule by saying nothing, which a webhook or OpenShift may fill in."""

    rule: str
    by: str
    of: str
    silent: bool

    @property
    def where(self) -> tuple[str, str]:
        return self.rule, self.by


FILLS, ANYTHING = "fills", "anything"


def _each(level: str, minor: int, metadata: Obj, spec: Obj) -> list[_Breach]:
    """The rules a pod breaks, each with the container that does."""
    bare = {k: v for k, v in spec.items() if k not in _BOXES}
    own = _broken(level, minor, metadata, bare)
    out = [_breach(rule, "", bare, {}) for rule in own]
    for field in _BOXES:
        for box in spec.get(field) or []:
            held = _broken(level, minor, metadata, {**bare, field: [box]})
            out += [_breach(rule, str(box.get("name")), bare, box) for rule in held if rule not in own]
    return out


def _breach(rule: str, by: str, bare: Obj, box: Obj) -> _Breach:
    pod, own = _context(bare), _context(box)
    if rule == "allowPrivilegeEscalation":
        of: Any = own.get(rule)
        silent = of is None
    elif rule in {"runAsNonRoot", "seccompProfile_restricted"}:
        of = [c.get(rule.partition("_")[0]) for c in (own, pod)]
        silent = of == [None, None]
    elif rule == "capabilities_restricted":
        of = own.get("capabilities") or {}
        silent = not {*(of.get("add") or [])} - {"NET_BIND_SERVICE"}
    else:
        of = [pod, own, *(box.get(k) for k in _BOX), *(bare.get(k) for k in _SHAPE["spec"])]
        silent = False
    return _Breach(rule, by, repr(of), silent)


def next_pod(
    p: Policy, template: Any, pod: Obj | None, before: Any = None, *, made_so: bool | None = None, altered: str = "",
    oldest: int = OLDEST,
) -> tuple[str, str]:  # fmt: skip
    """Whether the next pod of a workload is let in: `fine`, `refused` or `unknown`, and why.

    The template is what its controller sends, and something may change that on its way in: the pod that runs shows what
    was done to the one it was made from. ``before`` is the template that ran until now when the command gives another
    one, ``made_so`` whether the pod was made from that one, or from ``template`` without it, and None when that is not
    known. ``altered`` is what there is that changes pods: nothing that was seen, FILLS or ANYTHING."""
    if p.level == "privileged":
        return "fine", ""
    given: list[tuple[Obj, Obj] | None] = []
    for of, what in ((template, "its template"), (pod, "its pod"), (before, "the template it has now")):
        if of is None:
            given.append(None)
            continue
        meta, spec = (of.get(k) if isinstance(of, dict) else None for k in ("metadata", "spec"))
        if isinstance(spec, dict):  # nobody makes the next pod with the ephemeral containers of this one
            spec = {k: v for k, v in spec.items() if k != "ephemeralContainers"}
        odd = "" if isinstance(spec, dict) else "spec"
        if odd := odd or _odd({"metadata": {} if meta is None else meta, "spec": spec}, _SHAPE):
            return "unknown", f"{what} has a {odd} that is missing or not of its type"
        given.append((meta or {}, spec or {}))
    now, then, old = given
    if now is None and then is None:
        return "unknown", "neither its template nor one of its pods could be read"
    said = []
    for minor in minors(p, oldest):
        a, b, c = (None if g is None else _each(p.level, minor, *g) for g in (now, then, old))
        state, why = _settled(a, b, c, made_so, altered)
        if state == "refused":
            why = ", ".join(violations(p.level, minor, *(now or then or ({}, {}))))
        said.append((state, why))
    if len({state for state, _ in said}) > 1:
        return "unknown", "it goes by the version of the API server"
    return said[-1]


def _settled(
    now: list[_Breach] | None, then: list[_Breach] | None, old: list[_Breach] | None, made_so: bool | None,
    altered: str,
) -> tuple[str, str]:  # fmt: skip
    """`next_pod` for one version, from what the template, the pod that runs and the template before break."""
    if now is None:
        return ("refused", "") if then else ("fine", "")
    if then is None:
        if altered == ANYTHING:
            return "unknown", "a mutating webhook may change them, and none runs to show it"
        if now and altered and not [x for x in now if not x.silent]:
            return "unknown", "OpenShift fills in what a pod does not say, and none runs to show it"
        return ("refused", "") if now else ("fine", "")
    shown = {x.where for x in then}
    wrong = {x.where for x in then if not x.silent}
    if both := [x for x in now if x.where in shown]:
        if made_so or not altered or [x for x in both if not (x.silent and x.where in wrong)]:
            return "refused", ""
        # The pod is of another template, which said something wrong where this one leaves it to be filled in.
        return "unknown", "the pod that runs may be older than its template, so what changes the next one is not known"
    # From here on the pod that runs breaks nothing its new template does.
    had = {x.where: x.of for x in now if made_so} if old is None else {x.where: x.of for x in old}
    fresh = [x for x in now if x.where not in had]
    if fresh and ((old is not None and [x for x in fresh if not x.silent]) or (
            not altered and (old is not None or made_so is False))):  # fmt: skip
        return "refused", ""
    if fresh or [x for x in now if had[x.where] != x.of]:
        return "unknown", "the pod that runs meets it and its template does not, and what makes the difference " \
                          "for the next one is not known"  # fmt: skip
    if shown - {x.where for x in (now if old is None else old)} and (made_so is not False or altered):
        return "unknown", "the pod that runs has more than its template, so something changes its pods on their way in"
    if now and not made_so:
        return "unknown", "the pod that runs may be older than its template, so what changes the next one is not known"
    if altered != ANYTHING and [x for x in now if not x.silent]:
        return "unknown", "the pod that runs meets it and its template does not, and nothing that was seen explains it"
    return "fine", ""


_FLAG = {"type": str}
_CONTEXT: Obj = {
    "privileged": bool, "allowPrivilegeEscalation": bool, "runAsNonRoot": bool, "runAsUser": int, "procMount": str,
    "capabilities": {"add": [str], "drop": [str]}, "seLinuxOptions": {"type": str, "user": str, "role": str},
    "seccompProfile": _FLAG, "appArmorProfile": _FLAG, "windowsOptions": {"hostProcess": bool},
    "sysctls": [{"name": str}],
}  # fmt: skip
_PROBE: Obj = {"httpGet": {"host": str}, "tcpSocket": {"host": str}}
_BOX: Obj = {
    "name": str, "securityContext": _CONTEXT, "ports": [{"hostPort": int}], "livenessProbe": _PROBE,
    "readinessProbe": _PROBE, "startupProbe": _PROBE, "lifecycle": {"postStart": _PROBE, "preStop": _PROBE},
}  # fmt: skip
_BOXES = ("initContainers", "containers", "ephemeralContainers")
#: The fields the rules read, each with its type in the API. A list holds things of the type in it.
_SHAPE: Obj = {
    "metadata": {"annotations": {"*": str}},
    "spec": {**{k: [_BOX] for k in _BOXES}, "securityContext": _CONTEXT, "volumes": [{"name": str}],
             "hostNetwork": bool, "hostPID": bool, "hostIPC": bool, "hostUsers": bool, "os": {"name": str}},
}  # fmt: skip


def _odd(value: Any, shape: Any, path: str = "") -> str:
    """The first field that is not of the type the API gives it, or ""."""
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            return path
        wanted = dict.fromkeys(value, shape["*"]) if "*" in shape else shape
        return next((found for k, of in wanted.items() if value.get(k) is not None
                     and (found := _odd(value[k], of, f"{path}.{k}".lstrip(".")[:80]))),
                    "" if path != "spec" or value.get("containers") else "spec.containers")  # fmt: skip
    if isinstance(shape, list):
        if not isinstance(value, list):
            return path
        return next((found for x in value if (found := _odd(x, shape[0], path))), "")
    return "" if isinstance(value, shape) and not (shape is int and isinstance(value, bool)) else path


# -- the rules ------------------------------------------------------------------------------------------------------


def _boxes(spec: Obj) -> Iterator[Obj]:
    for field in _BOXES:
        yield from spec.get(field) or []


def _context(of: Obj) -> Obj:
    return of.get("securityContext") or {}


def _named(boxes: Iterable[Obj]) -> str:
    names = [str(c.get("name")) for c in boxes]
    return f"container{'s' if len(names) != 1 else ''} {_quoted(names)}"


def _quoted(names: list[str], mark: str = '"') -> str:
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return ", ".join(f"{mark}{n[:63]}{mark}" for n in names[:5]) + more


def _windows(spec: Obj) -> bool:
    return (spec.get("os") or {}).get("name") == "windows"


def _own_users(minor: int, spec: Obj) -> bool:
    return minor >= 35 and spec.get("hostUsers") is False


def _bad(spec: Obj, test: Callable[[Obj], bool]) -> list[Obj]:
    return [c for c in _boxes(spec) if test(c)]


def _apparmor(_: int, metadata: Obj, spec: Obj) -> str:
    def wrong(of: Obj) -> bool:
        profile = _context(of).get("appArmorProfile")
        return profile is not None and profile.get("type") not in _PROFILES

    held = [v for k, v in (metadata.get("annotations") or {}).items() if k.startswith(_APPARMOR)]
    notes = [v for v in held if v not in {"", "runtime/default"} and not v.startswith("localhost/")]
    return "forbidden AppArmor profile" if wrong(spec) or _bad(spec, wrong) or notes else ""


def _capabilities(_: int, __: Obj, spec: Obj) -> str:
    bad = _bad(spec, lambda c: bool({*((_context(c).get("capabilities") or {}).get("add") or [])} - _CAPABILITIES))
    return f"non-default capabilities ({_named(bad)})" if bad else ""


def _host_namespaces(_: int, __: Obj, spec: Obj) -> str:
    held = [f"{k}=true" for k in ("hostNetwork", "hostPID", "hostIPC") if spec.get(k)]
    return f"host namespaces ({', '.join(held)})" if held else ""


def _host_path(_: int, __: Obj, spec: Obj) -> str:
    held = [str(v.get("name")) for v in spec.get("volumes") or [] if v.get("hostPath") is not None]
    return f"hostPath volumes ({_quoted(held)})" if held else ""


def _host_ports(_: int, __: Obj, spec: Obj) -> str:
    bad = _bad(spec, lambda c: any(p.get("hostPort") for p in c.get("ports") or []))
    return f"hostPort ({_named(bad)})" if bad else ""


def _probe_hosts(_: int, __: Obj, spec: Obj) -> str:
    def named(of: Any) -> bool:
        return any(((of or {}).get(k) or {}).get("host") for k in ("httpGet", "tcpSocket"))

    def wrong(c: Obj) -> bool:
        cycle = c.get("lifecycle") or {}
        held = [c.get(k) for k in ("livenessProbe", "readinessProbe", "startupProbe")]
        return any(named(x) for x in [*held, cycle.get("postStart"), cycle.get("preStop")])

    bad = _bad(spec, wrong)
    return f"probe or lifecycle host ({_named(bad)})" if bad else ""


def _privileged(_: int, __: Obj, spec: Obj) -> str:
    bad = _bad(spec, lambda c: _context(c).get("privileged") is True)
    return f"privileged ({_named(bad)})" if bad else ""


def _proc_mount(_: int, __: Obj, spec: Obj) -> str:
    bad = _bad(spec, lambda c: _context(c).get("procMount") not in {None, "Default"})
    return f"procMount ({_named(bad)})" if bad else ""


def _proc_mount_baseline(minor: int, metadata: Obj, spec: Obj) -> str:
    return "" if _own_users(minor, spec) else _proc_mount(minor, metadata, spec)


def _selinux(minor: int, _: Obj, spec: Obj) -> str:
    types = {None, "", "container_t", "container_init_t", "container_kvm_t"}
    types |= {"container_engine_t"} if minor >= 31 else set()

    def wrong(of: Obj) -> bool:
        held = _context(of).get("seLinuxOptions")
        return held is not None and (held.get("type") not in types or bool(held.get("user") or held.get("role")))

    return "seLinuxOptions" if wrong(spec) or _bad(spec, wrong) else ""


def _seccomp_type(of: Obj) -> str | None:
    """The profile's type, "" when it names none, None when nothing is set."""
    held = _context(of).get("seccompProfile")
    return None if held is None else str(held.get("type") or "")


def _seccomp_baseline(minor: int, metadata: Obj, spec: Obj) -> str:
    if minor < 19:
        notes = metadata.get("annotations") or {}
        keys = [_SECCOMP, *(f"{_SECCOMP_OF}{c.get('name')}" for c in _boxes(spec))]
        bad = [k for k in keys if k in notes and notes[k] not in {"runtime/default", "docker/default"}
               and not notes[k].startswith("localhost/")]  # fmt: skip
        return "seccompProfile" if bad else ""

    def wrong(of: Obj) -> bool:
        return _seccomp_type(of) not in {None, *_PROFILES}

    return "seccompProfile" if wrong(spec) or _bad(spec, wrong) else ""


def _seccomp_restricted(minor: int, metadata: Obj, spec: Obj) -> str:
    if minor >= 25 and _windows(spec):
        return ""
    if why := _seccomp_baseline(minor, metadata, spec):
        return why
    bad = [] if _seccomp_type(spec) in _PROFILES else _bad(spec, lambda c: _seccomp_type(c) is None)
    return f"seccompProfile (pod or {_named(bad)} must set it to RuntimeDefault or Localhost)" if bad else ""


def _sysctls(minor: int, _: Obj, spec: Obj) -> str:
    fine = {name for since, names in _SYSCTLS.items() if minor >= since for name in names}
    bad = [str(s.get("name")) for s in _context(spec).get("sysctls") or [] if s.get("name") not in fine]
    return f"forbidden sysctls ({_quoted(bad, '')})" if bad else ""


def _windows_host(_: int, __: Obj, spec: Obj) -> str:
    def wrong(of: Obj) -> bool:
        return (_context(of).get("windowsOptions") or {}).get("hostProcess") is True

    return "hostProcess" if wrong(spec) or _bad(spec, wrong) else ""


def _escalation(minor: int, _: Obj, spec: Obj) -> str:
    if minor >= 25 and _windows(spec):
        return ""
    bad = _bad(spec, lambda c: _context(c).get("allowPrivilegeEscalation") is not False)
    return f"allowPrivilegeEscalation != false ({_named(bad)})" if bad else ""


def _drop_all(minor: int, _: Obj, spec: Obj) -> str:
    if minor >= 25 and _windows(spec):
        return ""

    def wrong(c: Obj) -> bool:
        held = _context(c).get("capabilities") or {}
        return "ALL" not in (held.get("drop") or []) or bool({*(held.get("add") or [])} - {"NET_BIND_SERVICE"})

    bad = _bad(spec, wrong)
    return f"unrestricted capabilities ({_named(bad)})" if bad else ""


def _volumes(_: int, __: Obj, spec: Obj) -> str:
    # One without a source is made an emptyDir before this is asked.
    held = [(v.get("name"), {k for k, x in v.items() if k != "name" and x is not None})
            for v in spec.get("volumes") or []]  # fmt: skip
    bad = [str(name) for name, kinds in held if kinds and not kinds & _VOLUMES]
    return f"restricted volume types ({_quoted(bad)})" if bad else ""


def _non_root(minor: int, _: Obj, spec: Obj) -> str:
    if _own_users(minor, spec):
        return ""
    pod = _context(spec).get("runAsNonRoot")
    bad = _bad(spec, lambda c: _context(c).get("runAsNonRoot") is False
               or (_context(c).get("runAsNonRoot") is None and pod is not True))  # fmt: skip
    return f"runAsNonRoot != true ({_named(bad)})" if bad else "runAsNonRoot != true (pod)" if pod is False else ""


def _user_zero(minor: int, _: Obj, spec: Obj) -> str:
    if _own_users(minor, spec):
        return ""
    bad = _bad(spec, lambda c: _context(c).get("runAsUser") == 0)
    return (
        f"runAsUser=0 ({_named(bad)})" if bad else "runAsUser=0 (pod)" if _context(spec).get("runAsUser") == 0 else ""
    )


_END = 10**9
#: name, level, the first version it holds for and the one it ends with, and the rule.
_CHECKS: tuple[tuple[str, str, int, int, Callable[[int, Obj, Obj], str]], ...] = (
    ("appArmorProfile", "baseline", 0, _END, _apparmor),
    ("capabilities_baseline", "baseline", 0, _END, _capabilities),
    ("hostNamespaces", "baseline", 0, _END, _host_namespaces),
    ("hostPathVolumes", "baseline", 0, _END, _host_path),
    ("hostPorts", "baseline", 0, _END, _host_ports),
    ("hostProbesAndHostLifecycle", "baseline", 34, _END, _probe_hosts),
    ("privileged", "baseline", 0, _END, _privileged),
    ("procMount", "baseline", 0, _END, _proc_mount_baseline),
    ("seLinuxOptions", "baseline", 0, _END, _selinux),
    ("seccompProfile_baseline", "baseline", 0, _END, _seccomp_baseline),
    ("sysctls", "baseline", 0, _END, _sysctls),
    ("windowsHostProcess", "baseline", 0, _END, _windows_host),
    ("allowPrivilegeEscalation", "restricted", 8, _END, _escalation),
    ("capabilities_restricted", "restricted", 22, _END, _drop_all),
    ("procMount_restricted", "restricted", 35, _END, _proc_mount),
    ("restrictedVolumes", "restricted", 0, _END, _volumes),
    ("runAsNonRoot", "restricted", 0, _END, _non_root),
    ("runAsUser", "restricted", 23, _END, _user_zero),
    ("seccompProfile_restricted", "restricted", 19, _END, _seccomp_restricted),
)
#: Rules of the baseline that a stricter one of the restricted level stands in for, and from when.
_OVERRIDDEN = {"capabilities_baseline": 22, "hostPathVolumes": 0, "procMount": 35, "seccompProfile_baseline": 19}
