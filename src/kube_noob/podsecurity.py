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
#: From these versions on something is decided another way. `latest` is the version of the API server, which is not
#: read, so it is asked as each of those that are still in use.
CHANGES = (0, 8, 19, 22, 23, 25, 27, 29, 31, 32, 34, 35, 37)
IN_USE = tuple(v for v in CHANGES if v >= 29)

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
    level, found = labels.get(ENFORCE, "privileged"), re.fullmatch(r"v1\.([0-9]{1,6})", labels.get(VERSION, ""))
    return Policy(level if level in LEVELS else "restricted", int(found[1]) if found else None), wrong


def forbidden(p: Policy, metadata: Obj, spec: Obj) -> list[str] | None:
    """Why the policy refuses a pod, [] when it does not, or None when that goes by the version of the API server."""
    if p.level == "privileged":
        return []
    minors = IN_USE if p.minor is None else (p.minor,)
    said = [violations(p.level, m, metadata, spec) for m in minors]
    if len({bool(s) for s in said}) > 1:
        return None
    return said[-1]


def violations(level: str, minor: int, metadata: Obj, spec: Obj) -> list[str]:
    """The rules of one level and version that a pod breaks, in the words the API server uses."""
    out = []
    for name, of, since, until, check in _CHECKS:
        if (of == "baseline" or level == "restricted") and since <= minor < until:
            if of == "baseline" and level == "restricted" and minor >= _OVERRIDDEN.get(name, 10**9):
                continue
            if why := check(minor, metadata, spec):
                out.append(why)
    return out


def next_pod(p: Policy, template: Any, pod: Obj | None, before: Any = None) -> tuple[str, str]:
    """Whether the next pod of a workload is let in: `fine`, `refused` or `unknown`, and why.

    A webhook may change a pod on its way in, and the one that runs shows what it did. So the template is asked and the
    pod that runs, and where they differ the pod that runs only settles it while the template stays the same."""

    def ask(of: Any, metadata: Any = None) -> list[str] | None:
        if not isinstance(of, dict):
            return []
        meta = metadata if metadata is not None else of.get("metadata") or {}
        return forbidden(p, meta, {k: v for k, v in (of.get("spec") or {}).items() if k != "ephemeralContainers"})

    now, then = ask(template), ask(pod)
    if now is None or then is None:
        return "unknown", "it goes by the version of the API server"
    if not isinstance(template, dict):
        return ("refused", ", ".join(then)) if then else ("fine", "")
    if pod is None:
        return ("refused", ", ".join(now)) if now else ("fine", "")
    if before is None:
        if not then:
            return "fine", ""
        more = f"the pod that runs has more than its template: {', '.join(then)}"
        return ("refused", ", ".join(then)) if now else ("unknown", more)
    old = ask(before)
    if bool(old) != bool(then):
        return "unknown", "something changes its pods on their way in"
    return ("refused", ", ".join(now)) if now else ("fine", "")


# -- the rules ------------------------------------------------------------------------------------------------------


def _boxes(spec: Obj) -> Iterator[Obj]:
    for field in ("initContainers", "containers", "ephemeralContainers"):
        yield from spec.get(field) or []


def _context(of: Obj) -> Obj:
    return of.get("securityContext") or {}


def _named(boxes: Iterable[Obj]) -> str:
    names = [f'"{c.get("name")}"' for c in boxes]
    return f"container{'s' if len(names) != 1 else ''} {', '.join(names)}"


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
    held = [f'"{v.get("name")}"' for v in spec.get("volumes") or [] if v.get("hostPath") is not None]
    return f"hostPath volumes ({', '.join(held)})" if held else ""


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
    return f"forbidden sysctls ({', '.join(bad)})" if bad else ""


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
    bad = [f'"{name}"' for name, kinds in held if kinds and not kinds & _VOLUMES]
    return f"restricted volume types ({', '.join(bad)})" if bad else ""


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
