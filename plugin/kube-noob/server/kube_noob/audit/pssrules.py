"""Pod Security Standards `baseline` fields no other rule read: SELinux, AppArmor, HostProcess, sysctls (G599).

KN-S042..KN-S045. What each value means is judged once, in `kube_noob.audit.pss`, which `posture contain`'s RC-1
reader (`kube_noob.containment.inpod`) reads as well. Before these rules a Pod with `seLinuxOptions.type: spc_t`,
`appArmorProfile: Unconfined` and the sysctl `kernel.msgmax` passed `gate --fail-on low` and `verify`, while
`posture contain` on the same file reported three paths out.

Each field is checked where Pod Security admission checks it: the pod-level value on its own and each container's
own value, init and ephemeral containers included. A value of a shape the API does not accept (an AppArmor type it
does not define, a `sysctls` that is not a list, an entry with no text name) is not a finding and not a pass: the
rule records that it could not decide that object (`AuditContext.cannot_decide`), so the report is undetermined.

Its own module, as `cprules` is, because the generated plugin copy of `rules.py` may not exceed 256 KiB; `rules.py`
imports it at the end of its body, which is what registers these rules.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from kube_noob.audit import pss
from kube_noob.audit.model import Finding, Severity, Stage
from kube_noob.audit.podspec import PodTemplate, containers
from kube_noob.audit.rules import WORKLOAD_SUBJECT, AuditContext, Rule, rule
from kube_noob.catalog import parse_minor
from kube_noob.yamlio import Document, PathT, get_path

_CITES = ("k8s-pss",)


def _minor(ctx: AuditContext) -> tuple[int, int] | None:
    try:
        return parse_minor(ctx.k8s_version)
    except ValueError:
        return None


def _contexts(pt: PodTemplate, pod_only: bool) -> Iterator[tuple[PathT, Any]]:
    """(path, securityContext) for the pod and (unless ``pod_only``) each of its containers."""
    yield (*pt.path, "securityContext"), pt.spec.get("securityContext")
    for c in () if pod_only else containers(pt):
        yield (*c.path, "securityContext"), c.container.get("securityContext")


def _unreadable(ctx: AuditContext, r: Rule, d: Document, what: str) -> None:
    ctx.cannot_decide(
        r.rule_id, f"{what} is not of a shape the API accepts, so whether it is baseline is unknown", d.ref()
    )


def _fields(ctx: AuditContext, r: Rule, key: str, pod_only: bool = False) -> Iterator[tuple[Document, PathT, Any]]:
    """(doc, path, value) of `key` in every securityContext that sets it; a securityContext that is not a mapping is
    recorded as undecided."""
    for d, pt in ctx.workloads():
        for at, sc in _contexts(pt, pod_only):
            if sc is None:
                continue
            if not isinstance(sc, dict):
                _unreadable(ctx, r, d, "a securityContext")
                continue
            if sc.get(key) is not None:
                yield d, (*at, key), sc[key]


@rule(
    "KN-S042",
    "SELinux type, user or role outside Pod Security baseline",
    Stage.AUDIT,
    "security",
    Severity.HIGH,
    "Leave seLinuxOptions.type unset or use container_t (container_init_t, container_kvm_t and, from 1.31, "
    "container_engine_t are also allowed), and remove seLinuxOptions.user and .role; seLinuxOptions.level may stay.",
    "Pod Security baseline allows only the container SELinux types and no custom user or role. spc_t (the "
    "'super-privileged container' type) and unconfined_t are not confined by SELinux at all, so the policy that "
    "keeps a container off the host's files and processes no longer applies to it. Admission checks the pod-level "
    "value on its own as well as each container's, because a container added later inherits it.",
    _CITES,
    subjects=(WORKLOAD_SUBJECT,),
)
def _s042(ctx: AuditContext, r: Rule) -> Iterator[Finding]:
    minor = _minor(ctx)
    for d, at, options in _fields(ctx, r, "seLinuxOptions"):
        for field, verdict, value in pss.selinux(options, minor):
            if verdict == pss.MALFORMED:
                _unreadable(ctx, r, d, f"seLinuxOptions{'.' + field if field else ''}")
                continue
            yield r.finding(
                d,
                (*at, field),
                f"seLinuxOptions.{field} is '{value}': Pod Security baseline allows "
                + (
                    "only container_t, container_init_t, container_kvm_t or container_engine_t, and an "
                    "unconfined SELinux type lifts the confinement that keeps the container off the host."
                    if field == "type"
                    else f"no custom SELinux {field}."
                ),
            )


@rule(
    "KN-S043",
    "AppArmor unconfined",
    Stage.AUDIT,
    "security",
    Severity.HIGH,
    "Set appArmorProfile.type to RuntimeDefault (or Localhost with a profile the nodes load), or the annotation "
    "container.apparmor.security.beta.kubernetes.io/<container> to runtime/default or localhost/<profile>.",
    "Pod Security baseline allows an AppArmor profile only of type RuntimeDefault or Localhost, and the annotation "
    "only as runtime/default or localhost/*. Unconfined removes the mandatory access control the runtime applies "
    "to the container, which is one of the layers between a compromised process and the node.",
    _CITES,
    subjects=(WORKLOAD_SUBJECT,),
)
def _s043(ctx: AuditContext, r: Rule) -> Iterator[Finding]:
    for d, at, profile in _fields(ctx, r, "appArmorProfile"):
        verdict = pss.apparmor_profile(profile)
        if verdict == pss.MALFORMED:
            _unreadable(ctx, r, d, "appArmorProfile")
        elif verdict == pss.FORBIDDEN:
            yield r.finding(
                d,
                (*at, "type"),
                "appArmorProfile.type is Unconfined: Pod Security baseline allows only RuntimeDefault or Localhost.",
            )
    seen: set[tuple[int, PathT]] = set()
    for d, pt in ctx.workloads():
        meta_path = pt.template_metadata_path  # a Pod's own `metadata`, else its template's
        if meta_path is None or (id(d), meta_path) in seen:
            continue
        seen.add((id(d), meta_path))
        notes = get_path(d.data, (*meta_path, "annotations"))
        if not isinstance(notes, dict):
            continue
        for key, value in notes.items():
            if not str(key).startswith(pss.APPARMOR_ANNOTATION):
                continue
            verdict = pss.apparmor_annotation(value)
            if verdict == pss.MALFORMED:
                _unreadable(ctx, r, d, f"the annotation {key}")
            elif verdict == pss.FORBIDDEN:
                yield r.finding(
                    d,
                    (*meta_path, "annotations", str(key)),
                    f"The annotation {key} is '{value}': Pod Security baseline allows only runtime/default or "
                    "localhost/<profile>.",
                )


@rule(
    "KN-S044",
    "Windows HostProcess container",
    Stage.AUDIT,
    "security",
    Severity.CRITICAL,
    "Remove windowsOptions.hostProcess, or set it to false, at pod and container level.",
    "A Windows HostProcess container runs as a process on the node, with the node's network and file system and "
    "the privileges of the user it names: the Windows equivalent of a privileged container, rated as KN-S001 is. "
    "Pod Security baseline allows windowsOptions.hostProcess only unset or false.",
    _CITES,
    subjects=(WORKLOAD_SUBJECT,),
)
def _s044(ctx: AuditContext, r: Rule) -> Iterator[Finding]:
    for d, at, options in _fields(ctx, r, "windowsOptions"):
        verdict = pss.host_process(options)
        if verdict == pss.MALFORMED:
            _unreadable(ctx, r, d, "windowsOptions.hostProcess")
        elif verdict == pss.FORBIDDEN:
            yield r.finding(
                d,
                (*at, "hostProcess"),
                "windowsOptions.hostProcess is true: the container runs on the Windows node as a host process, "
                "with the node's network, file system and privileges.",
            )


@rule(
    "KN-S045",
    "Pod sysctl outside the Pod Security baseline safe set",
    Stage.AUDIT,
    "security",
    Severity.HIGH,
    "Remove the sysctl, or keep to the safe set (kernel.shm_rmid_forced, net.ipv4.ip_local_port_range, "
    "net.ipv4.ip_unprivileged_port_start, net.ipv4.tcp_syncookies, net.ipv4.ping_group_range, "
    "net.ipv4.ip_local_reserved_ports, net.ipv4.tcp_keepalive_time, net.ipv4.tcp_fin_timeout, "
    "net.ipv4.tcp_keepalive_intvl, net.ipv4.tcp_keepalive_probes); set a node-level sysctl on the node instead.",
    "Pod Security baseline allows only the namespaced sysctls that are isolated per pod. Any other sysctl can "
    "change kernel state shared with every other pod on the node, or is refused by a kubelet that has not been told "
    "to allow it. A sysctls list kube-noob cannot read is undetermined, never safe.",
    _CITES,
    subjects=(WORKLOAD_SUBJECT,),
)
def _s045(ctx: AuditContext, r: Rule) -> Iterator[Finding]:
    minor = _minor(ctx)
    for d, at, value in _fields(ctx, r, "sysctls", pod_only=True):
        for i, verdict, name in pss.sysctls(value, minor):
            if verdict == pss.MALFORMED:
                _unreadable(ctx, r, d, "sysctls" if i is None else f"sysctls[{i}]")
                continue
            yield r.finding(
                d,
                (*at, i if i is not None else 0),
                f"Pod sysctl '{name}' is outside the Pod Security baseline safe set: it can change kernel state "
                "shared with the other pods on the node.",
            )
