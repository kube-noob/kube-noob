"""Kyverno's podSecurity rules, compiled (G661).

``CASES`` are pods and rules written by hand, a few for every control and every kind of exclude. The word beside each is
what Kyverno 1.19.2's own command line said of it. The record in ``tests/data/kyverno_cli_podsecurity.json`` is what the
same command line said of made-up rules and pods; ``scripts/kyverno_parity.py --standards`` writes it, and CI asks
Kyverno again.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_podsecurity as kpss
from kube_noob import vap
from kube_noob.cli import main

Obj = dict[str, Any]
RECORD = json.loads((Path(__file__).parent / "data" / "kyverno_cli_podsecurity.json").read_text(encoding="utf-8"))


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
        (_base(_x(PRIV, "*", field="spec.ephemeralContainers[*].securityContext.privileged", values="true")),
         _spec(ephemeralContainers=[_c("e", privileged=True)]), "pass"),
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
        (_base(), _spec(_c(windowsOptions={})), "pass"),
        (_base(_x(HOSTP, "*", field=C + "windowsOptions.hostProcess", values="true")), _spec(_c(windowsOptions=YES)),
         "pass"),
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
        (_base(), (_spec(), {ARMOR + "a": "", "x." + ARMOR + "a": "unconfined"}), "pass"),
        (_base(), (_spec(), {ARMOR + "a": "not-localhost/x"}), "fail"),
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
        # A profile without a type is wrong, and has no value, so that it passes any.
        (_base(), _spec(context={PROFILE: {}}), "fail"),
        (_base(_x(SECC, field=P + "seccompProfile.type", values="x")), _spec(context={PROFILE: {}}), "pass"),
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
        (_full(), _volumes({"emptyDir": None}), "fail"),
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
        (_full(version="v1.25"), _spec(_c(allowPrivilegeEscalation=None), os=WINDOWS), "pass"),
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
        ({"exclude": []}, _spec(_c(allowPrivilegeEscalation=True)), "fail"),
    ],
    "capabilitiesRestricted": [
        (_full(), _spec(_c(capabilities=None)), "fail"),
        (_full(), _caps(drop=["KILL"]), "fail"),
        (_full(), _caps(drop=["KILL", "ALL"]), "pass"),
        (_full(), _caps(drop=["ALL"], add=["CHOWN"]), "fail"),
        (_full(), _caps(drop=["ALL"], add=["NET_BIND_SERVICE"]), "pass"),
        (_full(), _caps(drop=["ALL"], add=["NET_BIND_SERVICE", "CHOWN"]), "fail"),
        (_full(_x(CAPS, "*", field=ADD, values="CH*")), _caps(drop=["ALL"], add=["CHOWN", "KILL"]), "fail"),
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
        (_full(_x(ROOT), _x(ROOT, "web")), _spec(ephemeralContainers=[WEB], context=NO_USER), "pass"),
        (_full(_x(ROOT, field=P + "runAsNonRoot", values="false")), _spec(_c(runAsNonRoot=True), context=NO_USER),
         "pass"),
        (_full(_x(ROOT, field=P + "runAsNonRoot", values="false"), _x(ROOT, field=C + "runAsNonRoot", values="x"),
               _x(ROOT, "web")), _spec(WEB, _c(), context=NO_USER), "pass"),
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
        (_full(_x(USER, "*", field=C + "runAsUser", values="0")), _spec(_c(runAsUser=0)), "pass"),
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
        (_full(_x(SECC), _x(SECC, "web")), _spec(initContainers=[WEB], context=QUIET), "pass"),
        # A container that sets nothing is not reported beside one that is set wrong, and gets through with it.
        (_full(_x(SECC, "web")), _spec(_c(), _c("b", "web", seccompProfile=BAD), context=QUIET), "pass"),
    ],
    # What is not of its type ends the rule in an error, at any level.
    "typed": [
        (_base(), {"containers": "x"}, "error"),
        (_base(), {"containers": [BARE, "x"]}, "error"),
        (_base(), {"containers": [BARE], "ephemeralContainers": "x"}, "error"),
        (_base(), {"containers": [{**BARE, "ports": [{"hostPort": 0}, {"hostPort": "80"}]}]}, "error"),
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


#: Kyverno's command line takes only the versions v1.19 to v1.32 and latest. For the others the word is that of its own
#: evaluation (``pkg/pss``), asked directly.
SECCOMP_POD, SECCOMP_OF = "seccomp.security.alpha.kubernetes.io/pod", "container.seccomp.security.alpha.kubernetes.io/"
OTHER_VERSIONS: list[tuple[Obj, Any, str]] = [
    (_base(version="v1.18"), (_spec(), {SECCOMP_POD: "unconfined"}), "fail"),
    (_base(version="v1.19"), (_spec(), {SECCOMP_POD: "unconfined"}), "pass"),
    (_base(version="v1.0"), (_spec(), {SECCOMP_POD: "docker/default", SECCOMP_OF + "a": "localhost/x"}), "pass"),
    (_base(version="v1.18"), (_spec(), {SECCOMP_OF + "a": "unconfined"}), "fail"),
    (_base(version="v1.18"), (_spec(), {SECCOMP_OF + "a": "not-localhost/x"}), "fail"),
    (_base(version="v1.18"), (_spec(), {SECCOMP_OF + "nobody": "unconfined"}), "pass"),
    (_base(version="v1.18"), _spec(context={PROFILE: BAD}), "pass"),
    (_base(_x(SECC), version="v1.18"), (_spec(), {SECCOMP_POD: "unconfined"}), "pass"),
    (_base(_x(SECC), version="v1.18"), (_spec(), {SECCOMP_OF + "a": "unconfined"}), "fail"),
    (_base(_x(SECC, "*"), version="v1.18"), (_spec(), {SECCOMP_OF + "a": "unconfined"}), "fail"),
    (
        _base(_x(SECC, field=f"metadata.annotations[{SECCOMP_POD}]", values="un*"), version="v1.5"),
        (_spec(), {SECCOMP_POD: "unconfined"}), "pass",
    ),
    (_full(version="v1.0"), _spec(_c(allowPrivilegeEscalation=None)), "fail"),
    (_base(version="v1.34"), _spec(_c(procMount="Unmasked"), hostUsers=False), "fail"),
    (_base(version="v1.35"), _spec(_c(procMount="Unmasked"), hostUsers=False), "pass"),
    (_full(version="v1.34"), _spec(context=SAID, hostUsers=False), "fail"),
    (_full(version="v1.40"), _spec(context=SAID, hostUsers=False), "pass"),
]  # fmt: skip


@pytest.mark.parametrize(("standard", "pod", "word"), OTHER_VERSIONS)
def test_a_version_kyverno_does_not_list_is_read_as_its_engine_would(standard: Obj, pod: Any, word: str) -> None:
    assert _says(standard, pod)[0] == word
    c = kc.compile_policy(_policy(standard))[0]
    listed = standard["version"] == "v1.19"
    assert any("takes the versions v1.19 to v1.32 and latest" in n for n in c.notes) is not listed


# -- held to Kyverno's own command line --------------------------------------------------------------------------------

WORDS = {"p": "pass", "f": "fail", "s": "skip", "e": "error", "n": "not matched"}


def test_what_kyverno_said_of_made_up_rules_and_pods_is_said_here() -> None:
    """Made, updated and deleted; pods, and what makes pods, whose rule Kyverno writes itself."""
    seen = dict.fromkeys(("CREATE", "UPDATE", "DELETE"), 0)
    for round_ in RECORD["rounds"]:
        for made in round_["rules"]:
            policy = _policy({}, action=made["action"])
            policy["spec"]["rules"] = [made["rule"]]
            compiled = kc.compile_policy(policy, cli=True)
            assert all(c.objects for c in compiled), [c.refused for c in compiled]
            for operation, answers in made["kyverno"].items():
                for o, letter in zip(round_["objects"], answers, strict=True):
                    if letter == ".":
                        continue
                    ns = o["metadata"]["namespace"]
                    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {}}}
                    words = [kc.status(c, kc.test_request(o, operation, space)) for c in compiled]
                    mine = next((w for w in words if w[0] != "not matched"), words[0])
                    assert mine[0] == WORDS[letter], (made["rule"], operation, o, mine)
                    seen[operation] += mine[0] != "not matched"
    assert seen["CREATE"] > 3500 and seen["UPDATE"] > 1500 and seen["DELETE"] > 50, seen


# -- what is asked of the request --------------------------------------------------------------------------------------

BROKEN, FINE = _pod(_spec(hostPID=True)), _pod(_spec())


def _on(policy: Obj, new: Obj | None, old: Obj | None = None, operation: str = "UPDATE") -> str:
    c = kc.compile_policy(policy)[0]
    assert c.objects, c.refused
    return kc.status(c, vap.Request(new, old=old, operation=operation))[0]


def test_an_update_of_a_pod_that_already_broke_the_rule_is_let_through() -> None:
    rule = _policy(_base())
    assert _on(rule, BROKEN, FINE) == "fail"
    assert _on(rule, BROKEN, BROKEN) == "skip"
    # Whatever it broke before: Kyverno compares that both fail, and not what for.
    assert _on(rule, BROKEN, _pod(_spec(_c(privileged=True)))) == "skip"
    assert _on(rule, FINE, BROKEN) == "pass"
    # An old object that could not be read did not fail.
    assert _on(rule, BROKEN, _pod({"containers": "x"})) == "fail"
    assert _on(_policy(_base(), validate={"allowExistingViolations": False}), BROKEN, BROKEN) == "fail"
    assert _on(_policy(_base(), action="Audit"), BROKEN, BROKEN) == "fail"


def test_with_preconditions_such_an_update_is_refused_as_kyverno_refuses_it() -> None:
    always = {"all": [{"key": "{{ request.object.metadata.name }}", "operator": "Equals", "value": "o"}]}
    rule = _policy(_base(), preconditions=always)
    assert _on(rule, BROKEN, BROKEN) == "fail" and _on(rule, FINE, BROKEN) == "pass"
    never = copy.deepcopy(always)
    never["all"][0]["operator"] = "NotEquals"
    assert _on(_policy(_base(), preconditions=never), BROKEN, FINE) == "skip"
    missing = {"all": [{"key": "{{ request.object.metadata.labels.x }}", "operator": "Equals", "value": "o"}]}
    assert _on(_policy(_base(), preconditions=missing), FINE, FINE) == "error"


def test_a_pod_that_is_deleted_is_held_to_nothing() -> None:
    c = kc.compile_policy(_policy(_base()))[0]
    assert kc.status(c, vap.Request(None, old=BROKEN, operation="DELETE"))[0] == "not matched"
    assert c.objects[0]["spec"]["matchConstraints"]["resourceRules"][0]["operations"] == ["CREATE", "UPDATE"]


def test_the_rules_kyverno_writes_for_controllers_find_the_pod_in_them() -> None:
    made = {c.rule: c for c in kc.compile_policy(_policy(_base()))}
    assert list(made) == ["r", "autogen-r", "autogen-cronjob-r"]
    bad, noted = _spec(hostPID=True), {"annotations": {ARMOR + "a": "unconfined"}}
    for kind in kpss.TEMPLATED:
        group = {"Job": "batch/v1", "ReplicationController": "v1"}.get(kind, "apps/v1")
        o: Obj = {"apiVersion": group, "kind": kind, "metadata": {"name": "w", "namespace": "default"}}
        for template, word in (({"spec": _spec()}, "pass"), ({"spec": bad}, "fail"),
                               ({"metadata": noted, "spec": _spec()}, "fail")):  # fmt: skip
            assert kc.status(made["autogen-r"], vap.Request({**o, "spec": {"template": template}}))[0] == word, kind
    cron: Obj = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "w", "namespace": "default"}}
    # Of a CronJob Kyverno reads the annotations of the job, and not those of its pods.
    for job, word in (({"spec": {"template": {"spec": bad}}}, "fail"),
                      ({"spec": {"template": {"metadata": noted, "spec": _spec()}}}, "pass"),
                      ({"metadata": noted, "spec": {"template": {"spec": _spec()}}}, "fail")):  # fmt: skip
        assert kc.status(made["autogen-cronjob-r"], vap.Request({**cron, "spec": {"jobTemplate": job}}))[0] == word


def test_a_rule_for_several_kinds_finds_the_pod_by_the_kind_and_ends_in_an_error_without_one() -> None:
    c = kc.compile_policy(_policy(_base(), kinds=("Pod", "Deployment", "CronJob", "Service")))[0]
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s", "namespace": "default"}, "spec": {}}
    deployment = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d", "namespace": "default"},
                  "spec": {"template": {"spec": _spec(hostPID=True)}}}  # fmt: skip
    words = [kc.status(c, vap.Request(o))[0] for o in (FINE, BROKEN, deployment, service)]
    assert words == ["pass", "fail", "fail", "error"]
    said = vap.decide(c.objects[0], c.objects[1:], vap.Request(service))
    assert said.outcome == "denied" and "the object has no pod" in said.violations[0].message


def test_the_message_is_the_rules_own_or_else_kyvernos() -> None:
    def refusal(policy: Obj) -> str:
        c = kc.compile_policy(policy)[0]
        d = vap.decide(c.objects[0], c.objects[1:], vap.Request(_pod(_spec(_c(privileged=True), hostPID=True))))
        return d.violations[0].message

    assert refusal(_policy(_base(), validate={"message": "Ask the platform\nteam."})) == "Ask the platform team."
    told = "Validation rule 'r' failed. It violates PodSecurity \"baseline:latest\": "
    assert refusal(_policy(_base())) == told + "(Forbidden reason: privileged)(Forbidden reason: host namespaces)"
    assert '"baseline:": (' in refusal(_policy({"level": "baseline"}))


def test_a_refusal_for_a_variable_names_the_variable_and_no_control_of_the_standard() -> None:
    # Kyverno ends a rule in an error where a variable of its preconditions is not there. The object breaks no control,
    # and to say that it violates the standard, with no control named, sends the reader looking for one.
    pre = {"all": [{"key": "{{ request.object.metadata.labels.team }}", "operator": "NotEquals", "value": "x"}]}
    c = kc.compile_policy(_policy(_base(), preconditions=pre))[0]

    def said(pod: Obj) -> str:
        d = vap.decide(c.objects[0], c.objects[1:], vap.Request(pod))
        assert d.outcome == "denied"
        return str(d.violations[0].message)

    told = "Kyverno has an error here: a variable of the rule, or of an exception, that it cannot work out"
    assert said(FINE) == told
    broken = {**BROKEN, "metadata": {**BROKEN["metadata"], "labels": {"team": "y"}}}
    assert "violates PodSecurity" in said(broken) and "Forbidden reason" in said(broken)
    fine = {**FINE, "metadata": {**FINE["metadata"], "labels": {"team": "y"}}}
    assert vap.decide(c.objects[0], c.objects[1:], vap.Request(fine)).outcome == "allowed"


def test_an_audited_rule_only_reports_also_an_object_it_cannot_read_beside_an_enforced_rule() -> None:
    audit = kc.compile_policy(_policy(_base(), action="Audit"))[0]
    assert [o["spec"].get("validationActions") for o in audit.objects] == [None, ["Audit"]]
    policy = _policy(_base(), action="Audit")
    policy["spec"]["rules"].append(
        {**copy.deepcopy(policy["spec"]["rules"][0]), "name": "s", "validate": {
            "podSecurity": _full(), "failureAction": "Enforce"}}
    )  # fmt: skip
    made = {c.rule: c for c in kc.compile_policy(policy)}
    assert [o["spec"].get("validationActions") for o in made["r"].objects] == [None, ["Audit"]]
    for asked in (vap.Request(_pod({"containers": "x"})), vap.Request(BROKEN)):
        assert vap.decide(made["r"].objects[0], made["r"].objects[1:], asked).outcome == "audited"
        assert vap.decide(made["s"].objects[0], made["s"].objects[1:], asked).outcome == "denied"


def test_an_item_that_is_null_is_refused_on_purpose() -> None:
    for spec in ({"containers": [None]}, {"containers": [BARE], "volumes": [None]},
                 {"containers": [{**BARE, "securityContext": {"capabilities": {"add": [None]}}}]}):  # fmt: skip
        said, why = _says(_base(), spec)
        assert said == "fail" and "cannot tell how Kyverno" in why


# -- what is not compiled, and what is said ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("standard", "reason"),
    [
        ("baseline", "a podSecurity that is no map"),
        ({}, "a podSecurity with nothing in it"),
        ({"level": "baseline", "foo": 1}, "a podSecurity with 'foo'"),
        ({"level": "Baseline"}, "the podSecurity level 'Baseline'"),
        ({"level": "baseline", "version": "1.24"}, "the podSecurity version '1.24'"),
        ({"level": "baseline", "version": ""}, "the podSecurity version ''"),
        ({"level": "baseline", "version": 1.24}, "the podSecurity version '1.24'"),
        ({"level": "baseline", "exclude": {}}, "an exclude that is no list"),
        ({"level": "baseline", "exclude": ["Seccomp"]}, "a podSecurity exclude that is no map"),
        (_base({"controlName": "Seccomp", "foo": 1}), "a podSecurity exclude with 'foo'"),
        (_base({"images": ["a"]}), "the control 'None', which Kyverno does not know"),
        (_base(_x("Capability", "*")), "the control 'Capability', which Kyverno does not know"),
        (_base(_x(CAPS)), "Capabilities without images"),
        (_base({"controlName": CAPS, "images": []}), "Capabilities without images"),
        (_base({"controlName": CAPS, "images": "nginx"}), "whose images is no list of texts"),
        (_base({"controlName": CAPS, "images": [1]}), "whose images is no list of texts"),
        (_base(_x(SPACES, "*")), "Host Namespaces with images"),
        (_base({"controlName": SPACES, "restrictedField": "spec.hostPID"}), "a restrictedField and no values"),
        (_base({"controlName": SPACES, "values": ["true"]}), "values and no restrictedField"),
        (_base({"controlName": SPACES, "restrictedField": 1, "values": ["true"]}), "restrictedField is no text"),
        (_base(_x(VOLS)), "Volume Types at the level baseline"),
        (_base(_x(ROOT)), "Running as Non-root at the level baseline"),
    ],
)
def test_what_kyverno_does_not_take_is_refused_with_the_reason(standard: Any, reason: str) -> None:
    c = kc.compile_policy(_policy(standard))[0]
    assert not c.objects and reason in c.refused.replace("podSecurity exclude that is no list", "an exclude that is "
                                                         "no list"), c.refused  # fmt: skip


@pytest.mark.parametrize(
    ("standard", "note"),
    [
        ({"level": "privileged"}, "the level privileged: Kyverno 1.19 holds a pod to every control of restricted"),
        ({"version": "latest"}, "no level: Kyverno 1.19 holds a pod to every control of restricted"),
        (_full(version="v1.21"), "as Kyverno 1.19 does: dropping all capabilities (1.22), runAsUser (1.23), the host"),
        (_base(version="v1.21"), "came after v1.21, as Kyverno 1.19 does: the host of a probe or a lifecycle hook"),
        (_full(_x(SECC)), "an exclude of Seccomp without images also lets one container through"),
        (_full(_x(ROOT, "a"), _x(ROOT), _x(ROOT, "b")), "this refuses more"),
        (_base(_x("AppArmor", field="metadata.annotations", values="*")), "exclude 1 (AppArmor) leaves nothing out"),
        (_base(_x(PRIV, "*"), _x("Sysctls", field="spec.x", values="*")), "exclude 2 (Sysctls) leaves nothing out"),
        (_base(_x(SPACES, field="spec.hostPID", values="yes")), "exclude 1 (Host Namespaces) leaves nothing out"),
        (_base(_x(SECC), version="v1.10"), "a container called fake"),
    ],
)
def test_what_nobody_would_expect_of_the_rule_is_said(standard: Obj, note: str) -> None:
    assert any(note in n for n in kc.compile_policy(_policy(standard))[0].notes)
    assert not kc.compile_policy(_policy(_full()))[0].notes


def test_excludes_in_an_order_that_is_not_followed_refuse_more_and_let_nothing_through() -> None:
    # Kyverno takes out the web container, then for the exclude without images the first that is left.
    mixed = _full(_x(ROOT, "web"), _x(ROOT), _x(ROOT, "db"))
    assert _says(mixed, _spec(WEB, _c("c", "db"), context=SAID))[0] == "pass"
    assert _says(mixed, _spec(WEB, _c(), context=SAID))[0] == "fail"


# -- the policies themselves -------------------------------------------------------------------------------------------


def _expressions(objects: list[Obj]) -> list[str]:
    return [
        str(e[k]) for o in objects for part in ("variables", "validations", "matchConditions")
        for e in o["spec"].get(part) or [] for k in ("expression", "messageExpression") if e.get(k)
    ]  # fmt: skip


def test_the_expressions_use_nothing_an_older_api_server_does_not_take() -> None:
    """An API server stores a new policy only with what the version before its own had. What lists can do since 1.33
    and later is therefore not used, so that 1.33 takes the policies too."""
    asked = [made["rule"]["validate"]["podSecurity"] for r in RECORD["rounds"] for made in r["rules"]]
    asked += [standard for _, _, standard, _, _ in EACH] + [standard for standard, _, _ in OTHER_VERSIONS]
    known = {"all", "contains", "double", "dyn", "endsWith", "exists", "filter", "has", "int", "map", "matches",
             "orValue", "size", "startsWith", "string", "type"}  # fmt: skip
    for standard in asked:
        for text in _expressions(kc.compile_policy(_policy(standard))[0].objects):
            assert len(text) < 10_000
            assert "[]" not in text.replace(" : [])", "") and "[dyn(" not in text
            assert set(re.findall(r"([A-Za-z_]+)\(", re.sub(r'"(\\.|[^"\\])*"', '""', text))) <= known, text


def test_an_expression_an_api_server_would_not_store_is_refused() -> None:
    many = [f"registry.example.com/team-{i}/*" for i in range(4000)]
    c = kc.compile_policy(_policy(_base(_x(PRIV, *many))))[0]
    assert not c.objects and "characters, where an API server takes 100000" in c.refused


#: What to break in the module for each variable of the policy: the method that writes it, or a list it reads.
CONTROLS = {
    "privileged": "privileged", "hostPorts": "host_ports", "procMount": "proc_mount",
    "capabilitiesBaseline": "capabilities_baseline", "windowsHostProcess": "host_process", "seLinuxOptions": "selinux",
    "hostNamespaces": "host_namespaces", "hostPathVolumes": "host_path_volumes", "sysctls": "sysctls",
    "appArmorProfile": "apparmor", "seccompBaseline": "seccomp_baseline", "hostProbes": "host_probes",
    "restrictedVolumes": "restricted_volumes", "allowPrivilegeEscalation": "escalation",
    "capabilitiesRestricted": "capabilities_restricted", "runAsNonRoot": "non_root", "runAsUser": "run_as_user",
    "seccompRestricted": "seccomp_restricted",
}  # fmt: skip


def _wrong(control: str) -> int:
    return sum(_says(standard, pod)[0] != word for standard, pod, word in CASES[control])


@pytest.mark.parametrize("control", CONTROLS)
def test_a_control_that_is_missing_is_seen(control: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert set(CONTROLS) == set(kpss.REASONS) == set(CASES) - {"none", "typed"}
    assert not _wrong(control)
    monkeypatch.setattr(kpss._Controls, CONTROLS[control], lambda self: "false")
    assert _wrong(control)


@pytest.mark.parametrize(
    ("control", "name", "changed"),
    [
        ("capabilitiesBaseline", "BASELINE_CAPABILITIES", (*kpss.BASELINE_CAPABILITIES, "NET_ADMIN")),
        ("capabilitiesBaseline", "BASELINE_CAPABILITIES", kpss.BASELINE_CAPABILITIES[1:]),
        ("sysctls", "SYSCTLS", kpss.SYSCTLS[:-1]),
        ("sysctls", "SYSCTLS", tuple((0, names) for _, names in kpss.SYSCTLS)),
        ("seLinuxOptions", "SELINUX_TYPES", kpss.SELINUX_TYPES[:1]),
        ("seLinuxOptions", "SELINUX_TYPES", tuple((0, names) for _, names in kpss.SELINUX_TYPES)),
        ("restrictedVolumes", "ALLOWED_VOLUMES", kpss.ALLOWED_VOLUMES[:-1]),
        ("restrictedVolumes", "ALLOWED_VOLUMES", (*kpss.ALLOWED_VOLUMES, "nfs")),
        ("restrictedVolumes", "OTHER_VOLUMES", tuple(reversed(kpss.OTHER_VOLUMES))),
        ("seccompBaseline", "PROFILES", (*kpss.PROFILES, "Unconfined")),
        ("appArmorProfile", "PROFILES", kpss.PROFILES[:1]),
    ],
)
def test_a_list_that_is_changed_is_seen(
    control: str, name: str, changed: tuple[Any, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(kpss, name, changed)
    assert _wrong(control)


def test_policy_compile_and_policy_test_take_such_a_rule(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "policy.yaml").write_text(json.dumps(_policy(_full(_x(CAPS, "app*")))), encoding="utf-8")
    assert main(["policy", "compile", "-f", str(tmp_path / "policy.yaml")]) == 0
    assert "kind: ValidatingAdmissionPolicyBinding" in capsys.readouterr().out
    objects = [_pod(_spec(_c(capabilities=None)), name="left"), _pod(_spec(WEB, _c(privileged=True)), name="bad")]
    (tmp_path / "pods.yaml").write_text("\n---\n".join(map(json.dumps, objects)), encoding="utf-8")
    results = [{"policy": "p", "rule": "r", "kind": "Pod", "resources": [name], "result": word}
               for name, word in (("left", "pass"), ("bad", "fail"))]  # fmt: skip
    test = {"policies": ["policy.yaml"], "resources": ["pods.yaml"], "results": results}
    (tmp_path / "kyverno-test.yaml").write_text(json.dumps(test), encoding="utf-8")
    assert main(["policy", "test", "-f", str(tmp_path)]) == 0
    assert "2 expected results met, 0 differ" in capsys.readouterr().out
