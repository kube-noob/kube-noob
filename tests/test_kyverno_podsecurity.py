"""Kyverno's podSecurity rules, compiled (G661).

``CASES`` are pods and rules written by hand, a few for every control and every kind of exclude. The word beside each is
what Kyverno 1.19.2's own command line said of it. The record in ``tests/data/kyverno_cli_podsecurity.json`` is what the
same command line said of made-up rules and pods; ``scripts/kyverno_parity.py --standards`` writes it, and CI asks
Kyverno again.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import vap
from kube_noob import kyverno_compile as kc

Obj = dict[str, Any]


def _policy(standard: Any, kinds: tuple[str, ...] = ("Pod",), action: str = "Enforce", **rule: Any) -> Obj:
    match = {"any": [{"resources": {"kinds": list(kinds)}}]}
    made = {"name": "r", "match": match, "validate": {"podSecurity": standard, **rule.pop("validate", {})}, **rule}
    return {
        "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
        "spec": {"validationFailureAction": action, "background": False, "rules": [made]},
    }  # fmt: skip


def _pod(spec: Any, annotations: Obj | None = None, name: str = "o") -> Obj:
    about: Obj = {"name": name, "namespace": "default", **({"annotations": annotations} if annotations else {})}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": about, "spec": spec}


def _c(name: str = "a", image: str = "app:1", /, **context: Any) -> Obj:
    """A container that meets the level restricted but for what is given. What is None is not there."""
    held = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, **context}
    return {"name": name, "image": image, "securityContext": {k: v for k, v in held.items() if v is not None}}


def _spec(*containers: Obj, context: Obj | None = None, **spec: Any) -> Obj:
    """The spec of a pod that meets the level restricted but for what is given."""
    held = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}, **(context or {})}
    kept = {k: v for k, v in held.items() if v is not None}
    return {"containers": list(containers) or [_c()], "securityContext": kept, **spec}


def _x(control: str, *images: str, field: str = "", values: str = "") -> Obj:
    """An exclude; ``values`` are its values with a space between."""
    made: Obj = {"controlName": control}
    if images:
        made["images"] = list(images)
    if field:
        made |= {"restrictedField": field, "values": values.split()}
    return made


def _base(*exclude: Obj, version: str = "latest", level: str = "baseline") -> Obj:
    return {"level": level, "version": version, **({"exclude": list(exclude)} if exclude else {})}


def _full(*exclude: Obj, version: str = "latest") -> Obj:
    return _base(*exclude, version=version, level="restricted")


def _sysctls(*names: str) -> Obj:
    return _spec(context={"sysctls": [{"name": n, "value": "1"} for n in names]})


def _volumes(*sources: Obj) -> Obj:
    return _spec(volumes=[{"name": f"v{i}", **s} for i, s in enumerate(sources)])


def _ports(*ports: int) -> Obj:
    return _spec({**_c(), "ports": [{"containerPort": 80 + i, "hostPort": p} for i, p in enumerate(ports)]})


def _hook(key: str, handler: Obj) -> Obj:
    return _spec({**_c(), key: handler})


BARE: Obj = {"name": "a", "image": "app:1"}
P, C = "spec.securityContext.", "spec.containers[*].securityContext."
PRIV, PORTS, PROC, CAPS = "Privileged Containers", "Host Ports", "/proc Mount Type", "Capabilities"
HOSTP, SPACES, PATHS, VOLS = "HostProcess", "Host Namespaces", "HostPath Volumes", "Volume Types"
ESC, ROOT, USER, SECC = "Privilege Escalation", "Running as Non-root", "Running as Non-root user", "Seccomp"
PORT, PATH, SYSCTL = "spec.containers[*].ports[*].hostPort", "spec.volumes[*].hostPath", P + "sysctls[*].name"
ADD, DROP, PROFILE = C + "capabilities.add", C + "capabilities.drop", "seccompProfile"
ARMOR = "container.apparmor.security.beta.kubernetes.io/"
NOTED = f"metadata.annotations[{ARMOR}%s]"
WINDOWS, LINUX = {"name": "windows"}, {"name": "linux"}
YES, BAD, SAID = {"hostProcess": True}, {"type": "Unconfined"}, {"runAsNonRoot": None}
QUIET, NO_USER = {PROFILE: None}, {"runAsNonRoot": False}
ALLOWED = ["AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP",
           "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"]  # fmt: skip
VOLUMES = ["configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected",
           "secret"]  # fmt: skip
WEB = _c("b", "web")
NFS, RBD, ETC, LOG = {"nfs": {}}, {"rbd": {}}, {"hostPath": {"path": "/etc"}}, {"hostPath": {"path": "/var/log"}}


def _probe(host: str, how: str = "httpGet") -> Obj:
    return {how: {"port": 1, "host": host}}


def _caps(**caps: list[str]) -> Obj:
    return _spec(_c(capabilities=caps))


#: By the variable of the compiled policy a case is about: the rule, the pod (its spec, and its annotations where it
#: has some), and Kyverno's word.
CASES: dict[str, list[tuple[Obj, Any, str]]] = {
    "none": [
        (_full(), _spec(), "pass"),
        (_base(), {"containers": [BARE]}, "pass"),
        (_base(), {}, "pass"),
        (_base(), {"containers": [{**BARE, "securityContext": None, "ports": None}], "volumes": None}, "pass"),
    ],
    "privileged": [
        (_base(), _spec(_c(privileged=True)), "fail"),
        (_base(), _spec(_c(privileged=False)), "pass"),
        (_full(), _spec(initContainers=[_c("i", privileged=True)]), "fail"),
        (_base(), _spec(ephemeralContainers=[_c("e", privileged=True)]), "fail"),
        (_base(_x(PRIV, "app*")), _spec(_c(privileged=True)), "pass"),
        (_base(_x(PRIV, "app")), _spec(_c(privileged=True)), "fail"),
        (_base(_x(PRIV, "app*")), _spec(_c(privileged=True), _c("b", "web", privileged=True)), "fail"),
        (_base(_x(PRIV, "app*", "web")), _spec(_c(privileged=True), _c("b", "web", privileged=True)), "pass"),
        (_base(_x(PRIV, "*", field=C + "privileged", values="true")), _spec(_c(privileged=True)), "pass"),
        (_base(_x(PRIV, "*", field=C + "privileged", values="false")), _spec(_c(privileged=True)), "fail"),
        # The field is of one list of containers, and an init container is in another.
        (_base(_x(PRIV, "*", field=C + "privileged", values="*")), _spec(initContainers=[_c("i", privileged=True)]),
         "fail"),
        (_base(_x(PORTS, "*")), _spec(_c(privileged=True)), "fail"),
    ],
    "hostPorts": [
        (_base(), _ports(0, 8080), "fail"),
        (_base(), _ports(0), "pass"),
        (_base(_x(PORTS, "app*")), _ports(80, 443), "pass"),
        (_base(_x(PORTS, "*", field=PORT, values="80")), _ports(80), "pass"),
        (_base(_x(PORTS, "*", field=PORT, values="80")), _ports(80, 443), "fail"),
        (_base(_x(PORTS, "*", field=PORT, values="80 4*")), _ports(80, 443), "pass"),
        # Two excludes that both find port 80 take out two ports, and one of them is 443.
        (_base(_x(PORTS, "*", field=PORT, values="80"), _x(PORTS, "*", field=PORT, values="8*")), _ports(80, 443),
         "pass"),
        (_base(_x(PORTS, "app*", field=PORT, values="80"), _x(PORTS, "web", field=PORT, values="80")), _ports(80, 443),
         "fail"),
    ],
    "procMount": [
        (_base(), _spec(_c(procMount="Unmasked")), "fail"),
        (_base(), _spec(_c(procMount="Default")), "pass"),
        (_base(), _spec(_c(procMount="Unmasked"), hostUsers=False), "pass"),
        (_base(version="v1.32"), _spec(_c(procMount="Unmasked"), hostUsers=False), "fail"),
        (_full(), _spec(_c(procMount="Unmasked"), hostUsers=False), "fail"),
        (_full(_x(PROC, "app:?")), _spec(_c(procMount="Unmasked")), "pass"),
        (_full(_x(PROC, "*", field=C + "procMount", values="Default")), _spec(_c(procMount="Unmasked")), "fail"),
    ],
    "capabilitiesBaseline": [
        (_base(), _caps(add=["CHOWN", "NET_ADMIN"]), "fail"),
        (_base(), _caps(add=ALLOWED), "pass"),
        (_base(_x(CAPS, "app*")), _caps(add=["NET_ADMIN"]), "pass"),
        (_base(_x(CAPS, "*", field=ADD, values="NET_*")), _caps(add=["CHOWN", "NET_ADMIN"]), "pass"),
        # One exclude has to have every capability that is wrong. Two that have one each take out nothing.
        (_base(_x(CAPS, "*", field=ADD, values="NET_* SYS_*")), _caps(add=["SYS_TIME", "NET_ADMIN"]), "pass"),
        (_base(_x(CAPS, "*", field=ADD, values="NET_*"), _x(CAPS, "*", field=ADD, values="SYS_*")),
         _caps(add=["SYS_TIME", "NET_ADMIN"]), "fail"),
        (_full(), _spec(_c(capabilities={"add": ["NET_ADMIN"]}), os=WINDOWS), "fail"),
    ],
    "windowsHostProcess": [
        (_base(), _spec(context={"windowsOptions": YES}), "fail"),
        (_base(), _spec(_c(windowsOptions=YES)), "fail"),
        (_base(), _spec(_c(windowsOptions={"hostProcess": False})), "pass"),
        # An exclude without images is about the pod alone, and one with images about the containers alone.
        (_base(_x(HOSTP)), _spec(context={"windowsOptions": YES}), "pass"),
        (_base(_x(HOSTP)), _spec(_c(windowsOptions=YES)), "fail"),
        (_base(_x(HOSTP, "*")), _spec(context={"windowsOptions": YES}), "fail"),
        (_base(_x(HOSTP), _x(HOSTP, "*")), _spec(_c(windowsOptions=YES), context={"windowsOptions": YES}), "pass"),
        (_base(_x(HOSTP, field=P + "windowsOptions.hostProcess", values="false")),
         _spec(context={"windowsOptions": YES}), "fail"),
    ],
    "seLinuxOptions": [
        (_base(), _spec(context={"seLinuxOptions": {"type": "spc_t"}}), "fail"),
        (_base(), _spec(context={"seLinuxOptions": {"type": "container_init_t"}}), "pass"),
        (_base(), _spec(_c(seLinuxOptions={"user": "system_u"})), "fail"),
        (_base(), _spec(_c(seLinuxOptions={"role": "sysadm_r"})), "fail"),
        (_base(), _spec(_c(seLinuxOptions={"type": "", "user": "", "role": ""})), "pass"),
        (_base(version="v1.31"), _spec(_c(seLinuxOptions={"type": "container_engine_t"})), "pass"),
        (_base(version="v1.30"), _spec(_c(seLinuxOptions={"type": "container_engine_t"})), "fail"),
        (_base(_x("SELinux", field=P + "seLinuxOptions.type", values="spc_t")),
         _spec(context={"seLinuxOptions": {"type": "spc_t"}}), "pass"),
        (_base(_x("SELinux", field=P + "seLinuxOptions.type", values="*")),
         _spec(context={"seLinuxOptions": {"type": "spc_t", "user": "u"}}), "fail"),
        (_base(_x("SELinux", "*", field=C + "seLinuxOptions.role", values="sys*")),
         _spec(_c(seLinuxOptions={"role": "sysadm_r"})), "pass"),
    ],
    "hostNamespaces": [
        (_base(), _spec(hostNetwork=True), "fail"),
        (_base(), _spec(hostPID=True), "fail"),
        (_base(), _spec(hostIPC=True), "fail"),
        (_base(), _spec(hostNetwork=False, hostPID=False, hostIPC=False), "pass"),
        (_base(_x(SPACES)), _spec(hostNetwork=True, hostPID=True), "pass"),
        (_base(_x(SPACES, field="spec.hostPID", values="true")), _spec(hostPID=True), "pass"),
        (_base(_x(SPACES, field="spec.hostPID", values="false")), _spec(hostPID=True), "fail"),
        (_base(_x(SPACES, field="spec.hostPID", values="true")), _spec(hostNetwork=True, hostPID=True), "fail"),
    ],
    "hostPathVolumes": [
        (_base(), _volumes({"emptyDir": {}}, ETC), "fail"),
        (_base(), _volumes(NFS), "pass"),
        (_base(_x(PATHS)), _volumes(ETC), "pass"),
        (_full(_x(VOLS)), _volumes(ETC), "fail"),
        (_base(_x(PATHS, field=PATH, values="/var/*")), _volumes(LOG), "pass"),
        (_base(_x(PATHS, field=PATH, values="/var/*")), _volumes(LOG, ETC), "fail"),
        # No path is no value, and passes any.
        (_base(_x(PATHS, field=PATH, values="/var/*")), _volumes({"hostPath": {}}), "pass"),
        (_base(_x(PATHS, field=PATH, values="/var/*"), _x(PATHS, field=PATH, values="/var/log")), _volumes(LOG, ETC),
         "pass"),
    ],
    "sysctls": [
        (_base(), _sysctls("kernel.msgmax"), "fail"),
        (_base(), _sysctls("kernel.shm_rmid_forced", "net.ipv4.tcp_syncookies"), "pass"),
        (_base(version="v1.26"), _sysctls("net.ipv4.ip_local_reserved_ports"), "fail"),
        (_base(version="v1.27"), _sysctls("net.ipv4.ip_local_reserved_ports"), "pass"),
        (_base(version="v1.28"), _sysctls("net.ipv4.tcp_fin_timeout"), "fail"),
        (_base(version="v1.29"), _sysctls("net.ipv4.tcp_fin_timeout"), "pass"),
        (_base(version="v1.31"), _sysctls("net.ipv4.tcp_rmem"), "fail"),
        (_base(version="v1.32"), _sysctls("net.ipv4.tcp_rmem"), "pass"),
        (_base(_x("Sysctls")), _sysctls("kernel.msgmax", "net.core.somaxconn"), "pass"),
        (_base(_x("Sysctls", field=SYSCTL, values="kernel.*")), _sysctls("kernel.msgmax", "net.core.somaxconn"),
         "fail"),
        (_base(_x("Sysctls", field=SYSCTL, values="kernel.*"), _x("Sysctls", field=SYSCTL, values="kernel.msgmax")),
         _sysctls("kernel.msgmax", "net.core.somaxconn"), "pass"),
    ],
    "appArmorProfile": [
        (_base(), _spec(context={"appArmorProfile": BAD}), "fail"),
        (_base(), _spec(_c(appArmorProfile=BAD)), "fail"),
        (_base(), _spec(_c(appArmorProfile={"type": "Localhost"})), "pass"),
        (_base(), (_spec(), {ARMOR + "a": "unconfined"}), "fail"),
        (_base(), (_spec(), {ARMOR + "nobody": "unconfined"}), "fail"),
        (_base(), (_spec(), {ARMOR + "a": "runtime/default", ARMOR + "b": "localhost/x"}), "pass"),
        (_base(), (_spec(), {ARMOR + "a": "", "other/a": "unconfined"}), "pass"),
        (_base(_x("AppArmor")), (_spec(), {ARMOR + "a": "unconfined"}), "pass"),
        (_base(_x("AppArmor", "*")), (_spec(), {ARMOR + "a": "unconfined"}), "fail"),
        (_base(_x("AppArmor", "*")), _spec(_c(appArmorProfile=BAD)), "pass"),
        (_base(_x("AppArmor", field=P + "appArmorProfile.type", values="Un*")),
         _spec(context={"appArmorProfile": BAD}), "pass"),
        # Kyverno names an annotation with its key, and each number in the key as a star.
        (_base(_x("AppArmor", field="metadata.annotations", values="*")), (_spec(), {ARMOR + "a": "unconfined"}),
         "fail"),
        (_base(_x("AppArmor", field=NOTED % "web", values="unconfined")), (_spec(), {ARMOR + "web": "unconfined"}),
         "pass"),
        (_base(_x("AppArmor", field=NOTED % "web1", values="*")), (_spec(), {ARMOR + "web1": "unconfined"}), "fail"),
        (_base(_x("AppArmor", field=NOTED % "web*", values="*")),
         (_spec(), {ARMOR + "web1": "unconfined", ARMOR + "web22": "unconfined"}), "pass"),
        (_base(_x("AppArmor", field=NOTED % "web*", values="*")), (_spec(), {ARMOR + "web": "unconfined"}), "fail"),
        (_base(_x("AppArmor", field=NOTED % "web*", values="a"), _x("AppArmor", field=NOTED % "web*", values="a*")),
         (_spec(), {ARMOR + "web1": "a", ARMOR + "web2": "b"}), "pass"),
    ],
    "seccompBaseline": [
        (_base(), _spec(context={PROFILE: BAD}), "fail"),
        (_base(), _spec(_c(seccompProfile=BAD)), "fail"),
        (_base(), _spec(_c(seccompProfile={"type": "Localhost"})), "pass"),
        (_base(_x(SECC)), _spec(context={PROFILE: BAD}), "pass"),
        (_base(_x(SECC)), _spec(_c(seccompProfile=BAD)), "fail"),
        (_base(_x(SECC, "app*", field=C + "seccompProfile.type", values="Un*")), _spec(_c(seccompProfile=BAD)), "pass"),
        (_full(_x(SECC)), _spec(_c(seccompProfile=BAD), context=QUIET), "fail"),
    ],
    "hostProbes": [
        (_base(), _hook("livenessProbe", _probe("1.2.3.4")), "fail"),
        (_base(), _hook("readinessProbe", _probe("h", "tcpSocket")), "fail"),
        (_base(), _hook("startupProbe", _probe("h")), "fail"),
        (_base(), _hook("lifecycle", {"preStop": _probe("h")}), "fail"),
        (_base(), _hook("lifecycle", {"postStart": _probe("h", "tcpSocket")}), "fail"),
        (_base(), _hook("livenessProbe", _probe("")), "pass"),
        # The published standards ask for it from 1.34 on, and Kyverno in every version.
        (_base(version="v1.19"), _hook("livenessProbe", _probe("h")), "fail"),
    ],
    "restrictedVolumes": [
        (_full(), _volumes(NFS), "fail"),
        (_full(), _volumes({}), "fail"),
        (_full(), _volumes(*({k: {}} for k in VOLUMES)), "pass"),
        (_full(_x(VOLS)), _volumes(NFS, RBD), "pass"),
        (_full(_x(PATHS)), _volumes(ETC), "fail"),
        (_full(_x(PATHS), _x(VOLS)), _volumes(ETC), "pass"),
        (_full(_x(VOLS, field="spec.volumes[*].nfs", values="x")), _volumes(NFS), "pass"),
        (_full(_x(VOLS, field="spec.volumes[*].nfs", values="x")), _volumes(NFS, RBD), "fail"),
        (_full(_x(VOLS, field="spec.volumes[*].nfs", values="x")), _volumes({"nfs": {}, "gitRepo": {}}), "fail"),
        (_full(_x(VOLS, field="spec.volumes[*].unknown", values="x")), _volumes({}), "pass"),
        (_full(_x(VOLS, field="spec.volumes[*]", values="*")), _volumes({}), "fail"),
    ],
    "allowPrivilegeEscalation": [
        (_full(), _spec(_c(allowPrivilegeEscalation=True)), "fail"),
        (_full(), _spec(_c(allowPrivilegeEscalation=None)), "fail"),
        (_base(), _spec(_c(allowPrivilegeEscalation=True)), "pass"),
        (_full(), _spec(_c(allowPrivilegeEscalation=None), os=WINDOWS), "pass"),
        (_full(), _spec(_c(allowPrivilegeEscalation=None), os=LINUX), "fail"),
        (_full(version="v1.24"), _spec(_c(allowPrivilegeEscalation=None), os=WINDOWS), "fail"),
        (_full(_x(ESC, "app*")), _spec(_c(allowPrivilegeEscalation=True)), "pass"),
        # A field that is not set has the value nil, and a container with no securityContext has none, which passes.
        (_full(_x(ESC, "*", field=C + "allowPrivilegeEscalation", values="true")),
         _spec(_c(allowPrivilegeEscalation=True)), "pass"),
        (_full(_x(ESC, "*", field=C + "allowPrivilegeEscalation", values="true")),
         _spec(_c(allowPrivilegeEscalation=None)), "fail"),
        (_full(_x(ESC, "*", field=C + "allowPrivilegeEscalation", values="nil")),
         _spec(_c(allowPrivilegeEscalation=None)), "pass"),
        (_full(_x(ESC, "*", field=C + "allowPrivilegeEscalation", values="nil")),
         _spec(_c(allowPrivilegeEscalation=True)), "fail"),
        (_full(_x(ESC, "*", field=C + "allowPrivilegeEscalation", values="true"), _x(CAPS, "*")), _spec(BARE), "pass"),
        # Only baseline is less than everything.
        ({"level": "privileged"}, _spec(_c(allowPrivilegeEscalation=True)), "fail"),
        ({"version": "latest"}, _spec(_c(allowPrivilegeEscalation=True)), "fail"),
    ],
    "capabilitiesRestricted": [
        (_full(), _spec(_c(capabilities=None)), "fail"),
        (_full(), _caps(drop=["KILL"]), "fail"),
        (_full(), _caps(drop=["KILL", "ALL"]), "pass"),
        (_full(), _caps(drop=["ALL"], add=["CHOWN"]), "fail"),
        (_full(), _caps(drop=["ALL"], add=["NET_BIND_SERVICE"]), "pass"),
        (_full(), _spec(_c(capabilities=None), os=WINDOWS), "pass"),
        (_full(version="v1.24"), _spec(_c(capabilities=None), os=WINDOWS), "fail"),
        # The published standards ask for it from 1.22 on.
        (_full(version="v1.19"), _spec(_c(capabilities=None)), "fail"),
        (_full(_x(CAPS, "web")), _spec(_c(capabilities=None)), "fail"),
        (_full(_x(CAPS, "app*")), _caps(add=["CHOWN"]), "pass"),
        (_full(_x(CAPS, "*", field=DROP, values="KILL")), _caps(drop=["KILL"]), "pass"),
        (_full(_x(CAPS, "*", field=DROP, values="KILL")), _caps(drop=["KILL", "MKNOD"]), "fail"),
        (_full(_x(CAPS, "*", field=DROP, values="KILL")), _spec(_c(capabilities=None)), "pass"),
        (_full(_x(CAPS, "*", field=ADD, values="CH*")), _caps(drop=["ALL"], add=["CHOWN", "NET_BIND_SERVICE"]), "pass"),
    ],
    "runAsNonRoot": [
        (_full(), _spec(context=SAID), "fail"),
        (_full(), _spec(_c(runAsNonRoot=True), context=SAID), "pass"),
        (_full(), _spec(_c(runAsNonRoot=False)), "fail"),
        (_full(), _spec(_c(runAsNonRoot=True), context=NO_USER), "fail"),
        (_full(), _spec(context=SAID, hostUsers=False), "pass"),
        (_full(version="v1.32"), _spec(context=SAID, hostUsers=False), "fail"),
        (_full(_x(ROOT, "app*")), _spec(context=SAID), "pass"),
        (_full(_x(ROOT, "app*")), _spec(context=NO_USER), "fail"),
        (_full(_x(ROOT, "*", field=C + "runAsNonRoot", values="true")), _spec(_c(runAsNonRoot=False)), "fail"),
        (_full(_x(ROOT, "*", field=C + "runAsNonRoot", values="true")), _spec(context=SAID), "pass"),
        # An exclude without images takes one container that sets nothing with it, and no more.
        (_full(_x(ROOT)), _spec(context=SAID), "pass"),
        (_full(_x(ROOT)), _spec(_c(), WEB, context=SAID), "fail"),
        (_full(_x(ROOT), _x(ROOT)), _spec(_c(), WEB, context=SAID), "pass"),
        (_full(_x(ROOT)), _spec(initContainers=[_c("i")], context=SAID), "fail"),
        (_full(_x(ROOT)), _spec(_c(runAsNonRoot=False)), "fail"),
        (_full(_x(ROOT)), _spec(_c(runAsNonRoot=False), context=SAID), "pass"),
        # Which one that is goes by their order; and where the pod itself is wrong, the last comes first.
        (_full(_x(ROOT), _x(ROOT, "web")), _spec(_c(), WEB, context=SAID), "pass"),
        (_full(_x(ROOT), _x(ROOT, "web")), _spec(WEB, _c(), context=SAID), "fail"),
        (_full(_x(ROOT), _x(ROOT, "web")), _spec(_c(), WEB, context=NO_USER), "fail"),
        (_full(_x(ROOT), _x(ROOT, "web")), _spec(WEB, _c(), context=NO_USER), "pass"),
        (_full(_x(ROOT, "web"), _x(ROOT)), _spec(WEB, _c(), context=SAID), "pass"),
    ],
    "runAsUser": [
        (_full(), _spec(context={"runAsUser": 0}), "fail"),
        (_full(), _spec(_c(runAsUser=0)), "fail"),
        (_full(), _spec(_c(runAsUser=1), context={"runAsUser": 1000}), "pass"),
        (_full(), _spec(_c(runAsUser=0), hostUsers=False), "pass"),
        (_full(version="v1.32"), _spec(_c(runAsUser=0), hostUsers=False), "fail"),
        (_full(version="v1.19"), _spec(_c(runAsUser=0)), "fail"),
        (_full(_x(USER)), _spec(context={"runAsUser": 0}), "pass"),
        (_full(_x(USER)), _spec(_c(runAsUser=0)), "fail"),
        (_full(_x(USER, "app*")), _spec(_c(runAsUser=0)), "pass"),
        (_full(_x(USER, field=P + "runAsUser", values="1*")), _spec(context={"runAsUser": 0}), "fail"),
    ],
    "seccompRestricted": [
        (_full(), _spec(context=QUIET), "fail"),
        (_base(), _spec(context=QUIET), "pass"),
        (_full(), _spec(_c(seccompProfile={"type": "Localhost"}), context=QUIET), "pass"),
        (_full(), _spec(context=QUIET, os=WINDOWS), "pass"),
        (_full(version="v1.24"), _spec(context=QUIET, os=WINDOWS), "fail"),
        (_full(_x(SECC, "app*")), _spec(context=QUIET), "pass"),
        (_full(_x(SECC, "web")), _spec(context=QUIET), "fail"),
        (_full(_x(SECC)), _spec(context=QUIET), "pass"),
        (_full(_x(SECC)), _spec(_c(), WEB, context=QUIET), "fail"),
        (_full(_x(SECC), _x(SECC, "web")), _spec(_c(), WEB, context=QUIET), "pass"),
        (_full(_x(SECC), _x(SECC, "web")), _spec(WEB, _c(), context=QUIET), "fail"),
        # A container that sets nothing is not reported beside one that is set wrong, and gets through with it.
        (_full(_x(SECC, "web")), _spec(_c(), _c("b", "web", seccompProfile=BAD), context=QUIET), "pass"),
    ],
    # What is not of its type ends the rule in an error, at any level.
    "typed": [
        (_base(), {"containers": "x"}, "error"),
        (_base(), {"containers": [{**BARE, "securityContext": {"privileged": "false"}}]}, "error"),
        (_base(), {"containers": [{**BARE, "securityContext": {"capabilities": {"add": "NET_ADMIN"}}}]}, "error"),
        (_base(), {"containers": [{**BARE, "ports": [{"hostPort": 80.5}]}]}, "error"),
        (_base(), {"containers": [{**BARE, "ports": [{"hostPort": 2**31}]}]}, "error"),
        (_base(), {"containers": [{**BARE, "livenessProbe": {"httpGet": {"host": 1}}}]}, "error"),
        (_base(), {"containers": [BARE], "volumes": [{"name": "a", "hostPath": "/etc"}]}, "error"),
        (_base(), {"containers": [BARE], "volumes": {"name": "a"}}, "error"),
        (_base(), {"containers": [BARE], "securityContext": {"sysctls": {"name": "a"}}}, "error"),
        (_base(), {"containers": [BARE], "hostNetwork": "true"}, "error"),
        (_base(), "x", "error"),
        (_base(), ({"containers": [BARE]}, {ARMOR + "a": 1}), "error"),
    ],
}  # fmt: skip
EACH = [(control, i, *case) for control, some in CASES.items() for i, case in enumerate(some)]


def _object(pod: Any, name: str = "o") -> Obj:
    return _pod(*pod, name=name) if isinstance(pod, tuple) else _pod(pod, name=name)


def _says(standard: Any, pod: Any) -> tuple[str, str]:
    c = kc.compile_policy(_policy(standard), cli=True)[0]
    assert c.objects, c.refused
    return kc.status(c, vap.Request(_object(pod)))


@pytest.mark.parametrize(
    ("control", "n", "standard", "pod", "word"), EACH, ids=[f"{control}-{n}" for control, n, *_ in EACH]
)
def test_a_pod_gets_the_word_kyverno_has_for_it(control: str, n: int, standard: Obj, pod: Any, word: str) -> None:
    said, why = _says(standard, pod)
    assert said == word, (standard, pod, why)
