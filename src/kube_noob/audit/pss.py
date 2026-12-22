"""Pod Security Standards `baseline`: the allowed values of four field families, judged in one place (G599).

https://kubernetes.io/docs/concepts/security/pod-security-standards/ (read 2026-12-22), the `baseline` profile:

- SELinux: `seLinuxOptions.type` unset, "", `container_t`, `container_init_t`, `container_kvm_t`, or
  `container_engine_t` (since 1.31); `seLinuxOptions.user` and `.role` unset or "". Pod, container, init container
  and ephemeral container.
- AppArmor: `appArmorProfile.type` unset, `RuntimeDefault` or `Localhost`; the annotation
  `container.apparmor.security.beta.kubernetes.io/<name>` unset, "", `runtime/default` or `localhost/*`.
- HostProcess: `windowsOptions.hostProcess` unset or false, pod and container level.
- Sysctls: only the safe set below (three entries since 1.27 and 1.29).

The audit (KN-S042..KN-S045, `kube_noob.audit.pssrules`) and `posture contain`'s RC-1 reader
(`kube_noob.containment.inpod`) both judge these fields here, so the two cannot disagree about what a value is.
They differ in WHERE they look, on purpose: Pod Security admission checks the pod-level field on its own, so the
audit does too (an ephemeral container added later by `kubectl debug` inherits it), while `posture contain` asks
what each container runs with and reads the effective value. A path `posture contain` reports is therefore always
an audit finding; a pod-level value every container overrides is an audit finding and not a path out.

Each judgement is three-valued: ``ALLOWED``, ``FORBIDDEN``, or ``MALFORMED`` -- a value of a shape the API does not
accept, which decides nothing and is never read as allowed.
"""

from __future__ import annotations

from typing import Any, Literal

Verdict = Literal["allowed", "forbidden", "malformed"]
ALLOWED: Verdict = "allowed"
FORBIDDEN: Verdict = "forbidden"
MALFORMED: Verdict = "malformed"

#: The baseline safe sysctls, with the Kubernetes minor each joined the list.
SAFE_SYSCTLS_SINCE: dict[str, tuple[int, int]] = {
    "kernel.shm_rmid_forced": (1, 0),
    "net.ipv4.ip_local_port_range": (1, 0),
    "net.ipv4.ip_unprivileged_port_start": (1, 0),
    "net.ipv4.tcp_syncookies": (1, 0),
    "net.ipv4.ping_group_range": (1, 0),
    "net.ipv4.ip_local_reserved_ports": (1, 27),
    "net.ipv4.tcp_keepalive_time": (1, 29),
    "net.ipv4.tcp_fin_timeout": (1, 29),
    "net.ipv4.tcp_keepalive_intvl": (1, 29),
    "net.ipv4.tcp_keepalive_probes": (1, 29),
}
#: The SELinux types baseline allows, with the minor each joined ("" is the API's "unset").
SAFE_SELINUX_TYPES_SINCE: dict[str, tuple[int, int]] = {
    "": (1, 0),
    "container_t": (1, 0),
    "container_init_t": (1, 0),
    "container_kvm_t": (1, 0),
    "container_engine_t": (1, 31),
}
SAFE_APPARMOR_TYPES = frozenset({"RuntimeDefault", "Localhost"})
#: Every type the API accepts for `appArmorProfile.type`; any other is refused by the API, so it is malformed here.
APPARMOR_TYPES = frozenset({*SAFE_APPARMOR_TYPES, "Unconfined"})
APPARMOR_ANNOTATION = "container.apparmor.security.beta.kubernetes.io/"


def _since(table: dict[str, tuple[int, int]], minor: tuple[int, int] | None) -> frozenset[str]:
    return frozenset(k for k, v in table.items() if minor is None or v <= minor)


def safe_sysctls(minor: tuple[int, int] | None = None) -> frozenset[str]:
    """The safe set at Kubernetes ``minor``; the newest list when it is None."""
    return _since(SAFE_SYSCTLS_SINCE, minor)


def safe_selinux_types(minor: tuple[int, int] | None = None) -> frozenset[str]:
    return _since(SAFE_SELINUX_TYPES_SINCE, minor)


SAFE_SYSCTLS = safe_sysctls()
SAFE_SELINUX_TYPES = safe_selinux_types()


def selinux(options: Any, minor: tuple[int, int] | None = None) -> list[tuple[str, Verdict, Any]]:
    """(field, verdict, value) for each part of one `seLinuxOptions` that is not allowed; empty when it is unset or
    allowed. ``field`` is "" when `seLinuxOptions` itself is not a mapping. `level` is not judged: baseline allows
    any level."""
    if options is None:
        return []
    if not isinstance(options, dict):
        return [("", MALFORMED, options)]
    out: list[tuple[str, Verdict, Any]] = []
    kind = options.get("type")
    if kind is not None:
        if not isinstance(kind, str):
            out.append(("type", MALFORMED, kind))
        elif kind not in safe_selinux_types(minor):
            out.append(("type", FORBIDDEN, kind))
    for f in ("user", "role"):
        value = options.get(f)
        if value is None or value == "":
            continue
        out.append((f, FORBIDDEN if isinstance(value, str) else MALFORMED, value))
    return out


def apparmor_profile(profile: Any) -> Verdict | None:
    """One `appArmorProfile`; None when it is unset."""
    if profile is None:
        return None
    kind = profile.get("type") if isinstance(profile, dict) else None
    if not isinstance(kind, str) or kind not in APPARMOR_TYPES:
        return MALFORMED
    return ALLOWED if kind in SAFE_APPARMOR_TYPES else FORBIDDEN


def apparmor_annotation(value: Any) -> Verdict:
    """The value of one `container.apparmor.security.beta.kubernetes.io/<name>` annotation. `unconfined` is
    forbidden; any value the API's own format check refuses is malformed."""
    if not isinstance(value, str):
        return MALFORMED
    if value in ("", "runtime/default") or (value.startswith("localhost/") and value != "localhost/"):
        return ALLOWED
    return FORBIDDEN if value == "unconfined" else MALFORMED


def host_process(options: Any) -> Verdict | None:
    """One `windowsOptions`; None when neither it nor its `hostProcess` is set."""
    if options is None:
        return None
    if not isinstance(options, dict):
        return MALFORMED
    value = options.get("hostProcess")
    if value is None:
        return None
    if not isinstance(value, bool):
        return MALFORMED
    return FORBIDDEN if value else ALLOWED


def sysctls(value: Any, minor: tuple[int, int] | None = None) -> list[tuple[int | None, Verdict, Any]]:
    """(index, verdict, name) for each entry of a pod's `sysctls` that is not allowed; index None when `sysctls`
    itself is not a list. An entry that is not a mapping, or whose name is not text, is malformed: what it sets
    cannot be read, so it is never counted as safe."""
    if value is None:
        return []
    if not isinstance(value, list):
        return [(None, MALFORMED, value)]
    safe = safe_sysctls(minor)
    out: list[tuple[int | None, Verdict, Any]] = []
    for i, entry in enumerate(value):
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str):
            out.append((i, MALFORMED, name))
        elif name not in safe:
            out.append((i, FORBIDDEN, name))
    return out
