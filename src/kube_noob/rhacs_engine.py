"""RHACS (StackRox) policies decided without Central: what a policy says of a workload, a process or an API request.

StackRox keeps its policies as sections of criteria. A policy is violated when one section is, and a section is when
every criterion in it matches *in the same part of the object*: the privileged container has to be the one with the
bad image. This is a port of the code that decides that (``pkg/booleanpolicy``: ``querybuilders``, ``evaluator``,
``pathutil``, ``mapeval``), with one answer more. StackRox holds what it has not seen for not being there. Here a
criterion that asks about something the input does not hold (an image's packages, a Service that may exist elsewhere)
is not decided, and a section that hangs on it is ``undetermined`` and never ``no``.

:func:`read_policy` reads one policy and refuses what StackRox refuses. :func:`decide` asks it about an object that
``kube_noob.rhacs_objects`` made.
"""

from __future__ import annotations

import datetime as dt
import re
import struct
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any

from kube_noob import doublestar, re2

Obj = dict[str, Any]
Path = tuple[str | int, ...]


@dataclass(frozen=True)
class Unseen:
    """A part of the object that the input does not hold, and why. It satisfies nothing, and a policy that only such
    a part keeps from being violated is not determined (G726). ``said`` is what the input does say of it, where that
    is not all: an advisory's own number, for a vulnerability whose CVE is not given."""

    why: str
    said: str = ""


YES, NO, UNKNOWN = "yes", "no", "undetermined"

#: The enumerations of StackRox's protos that a criterion can ask about, as they are numbered there.
ENUMS: dict[str, tuple[str, ...]] = {
    "exposure": ("UNSET", "EXTERNAL", "NODE", "INTERNAL", "HOST", "ROUTE"),
    "propagation": ("NONE", "HOST_TO_CONTAINER", "BIDIRECTIONAL"),
    "seccomp": ("UNCONFINED", "RUNTIME_DEFAULT", "LOCALHOST"),
    "permission": ("UNSET", "NONE", "DEFAULT", "ELEVATED_IN_NAMESPACE", "ELEVATED_CLUSTER_WIDE", "CLUSTER_ADMIN"),
    "verb": ("UNKNOWN", "CREATE", "UPDATE", "PATCH", "DELETE", "LIST", "GET", "WATCH", "PROXY"),
    "resource": (
        "UNKNOWN", "PODS_EXEC", "PODS_PORTFORWARD", "SECRETS", "CONFIGMAPS", "CLUSTER_ROLES", "CLUSTER_ROLE_BINDINGS",
        "NETWORK_POLICIES", "SECURITY_CONTEXT_CONSTRAINTS", "EGRESS_FIREWALLS", "PODS_ATTACH",
    ),
    "severity": tuple(f"{x}_VULNERABILITY_SEVERITY" for x in ("UNKNOWN", "LOW", "MODERATE", "IMPORTANT", "CRITICAL")),
    "state": ("OBSERVED", "DEFERRED", "FALSE_POSITIVE"),
}  # fmt: skip

_PARTS = "Containers.Image.Scan.Components"
_VULNS = f"{_PARTS}.Vulns"

#: Where each thing a criterion asks about is in a workload, and what it is there. ``days`` is a time, kept as the
#: seconds that have gone by since.
PATHS: dict[str, tuple[str, str]] = {
    "Add Capabilities": ("Containers.SecurityContext.AddCapabilities", "strings"),
    "Allow Privilege Escalation": ("Containers.SecurityContext.AllowPrivilegeEscalation", "bool"),
    "AppArmor Profile": ("Containers.Config.AppArmorProfile", "string"),
    "Automount Service Account Token": ("AutomountServiceAccountToken", "bool"),
    "CISA KEV": (f"{_VULNS}.CisaKev", "bool"),
    "Component And Version": (f"{_PARTS}.ComponentAndVersion.ComponentAndVersion", "string"),
    "Container Name": ("Containers.Name", "string"),
    "CVE": (f"{_VULNS}.Cve", "string"),
    "CVE Fix Available Timestamp": (f"{_VULNS}.FixAvailableTimestamp", "days"),
    "CVE Published On": (f"{_VULNS}.PublishedOn", "days"),
    "CVE Snoozed": (f"{_VULNS}.Suppressed", "bool"),
    "CVSS": (f"{_VULNS}.Cvss", "float"),
    "CPU Cores Limit": ("Containers.Resources.CpuCoresLimit", "float"),
    "CPU Cores Request": ("Containers.Resources.CpuCoresRequest", "float"),
    "Deployment Annotation": ("Annotations", "map"),
    "Deployment Label": ("Labels", "map"),
    "Drop Capabilities": ("Containers.SecurityContext.DropCapabilities", "strings"),
    "Dockerfile Line": ("Containers.Image.Metadata.V1.Layers.DockerfileLine.Line", "string"),
    "EPSS Probability": (f"{_VULNS}.Epss.EpssProbability", "float"),
    "Environment Variable": ("Containers.Config.Env.EnvironmentVariable.EnvVar", "string"),
    "Exposed Node Port": ("Ports.ExposureInfos.NodePort", "int"),
    "Exposure Level": ("Ports.ExposureInfos.Level", "exposure"),
    "First Image Occurrence Timestamp": (f"{_VULNS}.FirstImageOccurrence", "days"),
    "First System Occurrence Timestamp": (f"{_VULNS}.FirstSystemOccurrence", "days"),
    "Fixed By": (f"{_VULNS}.FixedBy", "string"),
    "Has Egress Network Policy": ("NetworkPoliciesApplied.HasEgressNetworkPolicy", "bool"),
    "Has Ingress Network Policy": ("NetworkPoliciesApplied.HasIngressNetworkPolicy", "bool"),
    "Host IPC": ("HostIpc", "bool"),
    "Host Network": ("HostNetwork", "bool"),
    "Host PID": ("HostPid", "bool"),
    "Image Created Time": ("Containers.Image.Metadata.V1.Created", "days"),
    "Image Label": ("Containers.Image.Metadata.V1.Labels", "map"),
    "Image OS": ("Containers.Image.Scan.OperatingSystem", "string"),
    "Image Registry": ("Containers.Image.Name.Registry", "string"),
    "Image Remote": ("Containers.Image.Name.Remote", "string"),
    "Image Scan": ("Containers.Image.Scanned", "nil"),
    "Image Scan Time": ("Containers.Image.Scan.ScanTime", "days"),
    "Image Sha": ("Containers.Image.Id", "string"),
    "Image Signature Verified By": (
        "Containers.Image.SignatureVerificationData.ImageSignatureVerified.VerifierIDs", "strings",
    ),
    "Image Tag": ("Containers.Image.Name.Tag", "string"),
    "Image User": ("Containers.Image.Metadata.V1.User", "string"),
    "Kubernetes API Verb": ("KubernetesEvent.ApiVerb", "verb"),
    "Kubernetes Resource": ("KubernetesEvent.Object.Resource", "resource"),
    "Kubernetes Resource Name": ("KubernetesEvent.Object.Name", "string"),
    "Kubernetes User Groups": ("KubernetesEvent.User.Groups", "strings"),
    "Kubernetes User Name": ("KubernetesEvent.User.Username", "string"),
    "Liveness Probe Defined": ("Containers.LivenessProbe.Defined", "bool"),
    "Memory Limit (MB)": ("Containers.Resources.MemoryMbLimit", "float"),
    "Memory Request (MB)": ("Containers.Resources.MemoryMbRequest", "float"),
    "Mount Propagation": ("Containers.Volumes.MountPropagation", "propagation"),
    "NVD CVSS": (f"{_VULNS}.NvdCvss", "float"),
    "Namespace": ("Namespace", "string"),
    "Not In Baseline": ("Containers.ProcessIndicator.BaselineResult.NotInBaseline", "bool"),
    "Not In Network Baseline": ("NetworkFlow.NotInNetworkBaseline", "bool"),
    "Port": ("Ports.ContainerPort", "int"),
    "Port Protocol": ("Ports.Protocol", "string"),
    "Privileged": ("Containers.SecurityContext.Privileged", "bool"),
    "Process Ancestor": ("Containers.ProcessIndicator.Signal.LineageInfo.ParentExecFilePath", "string"),
    "Process Arguments": ("Containers.ProcessIndicator.Signal.Args", "string"),
    "Process Name": ("Containers.ProcessIndicator.Signal.Name", "string"),
    "Process UID": ("Containers.ProcessIndicator.Signal.Uid", "uint"),
    "Read Only Root Filesystem": ("Containers.SecurityContext.ReadOnlyRootFilesystem", "bool"),
    "Readiness Probe Defined": ("Containers.ReadinessProbe.Defined", "bool"),
    "Replicas": ("Replicas", "int"),
    "Runtime Class": ("RuntimeClass", "string"),
    "Seccomp Profile Type": ("Containers.SecurityContext.SeccompProfile.Type", "seccomp"),
    "Service Account": ("ServiceAccount", "string"),
    "Service Account Permission Level": ("ServiceAccountPermissionLevel", "permission"),
    "Severity": (f"{_VULNS}.Severity", "severity"),
    "Volume Destination": ("Containers.Volumes.Destination", "string"),
    "Volume Name": ("Containers.Volumes.Name", "string"),
    "Volume ReadOnly": ("Containers.Volumes.ReadOnly", "bool"),
    "Volume Source": ("Containers.Volumes.Source", "string"),
    "Volume Type": ("Containers.Volumes.Type", "string"),
    "Vulnerability State": (f"{_VULNS}.State", "state"),
}  # fmt: skip
#: The same where a file was touched: the process that did it is in the event and not in a container. A node has no
#: workload around the event.
_TOUCHED: dict[str, tuple[str, str]] = {
    "File Operation": ("FileAccess.Operation.Operation", "string"),
    "File Path": ("FileAccess.FilePath.Path", "strings"),
    **{k: (v.replace("Containers.ProcessIndicator", "FileAccess.Process"), kind)
       for k, (v, kind) in PATHS.items() if k.startswith("Process ")},
}  # fmt: skip
FILE_PATHS = {**{k: v for k, v in PATHS.items() if k != "Not In Baseline"}, **_TOUCHED}
NODE_PATHS = _TOUCHED
#: The same for a line of the audit log, where the request is the whole object.
AUDIT_PATHS: dict[str, tuple[str, str]] = {
    "Is Impersonated User": ("ImpersonatedEventResult.IsImpersonatedUser", "bool"),
    "Kubernetes API Verb": ("ApiVerb", "verb"),
    "Kubernetes Resource": ("Object.Resource", "resource"),
    "Kubernetes Resource Name": ("Object.Name", "string"),
    "Kubernetes User Groups": ("User.Groups", "strings"),
    "Kubernetes User Name": ("User.Username", "string"),
    "Source IP Address": ("SourceIps", "strings"),
    "User Agent": ("UserAgent", "string"),
}

_CONTAINER = ("Container Name",)
_VOLUME = ("Container Name", "Volume Name", "Volume Source", "Volume Destination", "Volume ReadOnly", "Volume Type")
_PORT = ("Container Name", "Port", "Port Protocol")
_IMAGE = ("Container Name", "Image Sha")
_VULN = ("Container Name", "CVE", "CVSS", "Severity", "Component And Version")

_BOOL = "(?i:(true|false))"
_TEXT = ".*[^[:space:]]+.*"
_WHOLE = "([[:digit:]]+)"
_NUMBER = r"(<|>|<=|>=)?[[:space:]]*[[:digit:]]*\.?[[:digit:]]+"
_PAIR = "[^=]+=.*"
_CAPS = (
    "AUDIT_CONTROL|AUDIT_READ|AUDIT_WRITE|BLOCK_SUSPEND|CHOWN|DAC_OVERRIDE|DAC_READ_SEARCH|FOWNER|FSETID|IPC_LOCK|"
    "IPC_OWNER|KILL|LEASE|LINUX_IMMUTABLE|MAC_ADMIN|MAC_OVERRIDE|MKNOD|NET_ADMIN|NET_BIND_SERVICE|NET_BROADCAST|"
    "NET_RAW|SETGID|SETFCAP|SETPCAP|SETUID|SYS_ADMIN|SYS_BOOT|SYS_CHROOT|SYS_MODULE|SYS_NICE|SYS_PACCT|SYS_PTRACE|"
    "SYS_RAWIO|SYS_RESOURCE|SYS_TIME|SYS_TTY_CONFIG|SYSLOG|WAKE_ALARM"
)
_LINE = "ADD|ARG|CMD|COPY|ENTRYPOINT|ENV|EXPOSE|FROM|LABEL|MAINTAINER|ONBUILD|RUN|STOPSIGNAL|USER|VOLUME|WORKDIR"
_EPSS = (
    "(?:(?:<=|<)[[:space:]]*(?:100|[1-9][0-9]|[0-9])|(?:>=|>)[[:space:]]*(?:[1-9][0-9]|[0-9])|(?:100|[1-9][0-9]|[0-9]))"
)
_K8S_NAME = "(?i:[a-z0-9])(?i:[-:a-z0-9]*[a-z0-9])?"
_IP = (
    r"((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}))|(((?:[0-9A-Fa-f]{1,4}))((?::[0-9A-Fa-f]{1,4}))*::((?:[0-9A-Fa-f]{1,4}))"
    r"((?::[0-9A-Fa-f]{1,4}))*|((?:[0-9A-Fa-f]{1,4}))((?::[0-9A-Fa-f]{1,4})){7})"
)
_EVENT_RESOURCE = "(?i:PODS_EXEC|PODS_PORTFORWARD|PODS_ATTACH)"
_AUDIT_RESOURCE = (
    "(?i:SECRETS|CONFIGMAPS|CLUSTER_ROLES|CLUSTER_ROLE_BINDINGS|NETWORK_POLICIES|SECURITY_CONTEXT_CONSTRAINTS|"
    "EGRESS_FIREWALLS)"
)

WORKLOAD, AUDIT, NODE = "DEPLOYMENT_EVENT", "AUDIT_LOG_EVENT", "NODE_EVENT"
PROCESS, KUBE, FLOW, FILE, AUDITED = "process", "kubeEvent", "networkFlow", "fileAccess", "auditLogEvent"


@dataclass(frozen=True)
class Criterion:
    """One field name of StackRox: how it is asked, and what a value of it has to look like."""

    how: str
    label: str = ""
    valid: str = _TEXT
    context: tuple[str, ...] = ()
    kinds: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    negate: bool = True
    several: bool = True
    image: bool = False


def _image(how: str, label: str, valid: str = _TEXT, negate: bool = True, several: bool = True) -> Criterion:
    """A criterion that asks the image's metadata, its scan or its signature, which no manifest holds."""
    vuln = PATHS[label][0].startswith(_VULNS)
    # A hole that was put aside is none, but for the criteria on days: StackRox builds those without that
    how = f"vuln {how}" if vuln and how != "days" else how
    return Criterion(how, label, valid, _VULN if vuln else _IMAGE, negate=negate, several=several, image=True)


def _flag(label: str, context: tuple[str, ...] = (), negate: bool = False) -> Criterion:
    return Criterion("plain", label, _BOOL, context, negate=negate, several=False)


def _runtime(how: str, label: str, valid: str, kinds: tuple[str, ...], sources: tuple[str, ...], negate: bool = True,
             several: bool = True) -> Criterion:  # fmt: skip
    context = ("Container Name", "Process Name") if label == "Not In Baseline" else ()
    return Criterion(how, label, valid, context, kinds, sources, negate, several)


_BOTH = (NODE, WORKLOAD)
_ASKED = (KUBE, AUDITED)
_EITHER = (WORKLOAD, AUDIT)

CRITERIA: dict[str, Criterion] = {
    "Add Capabilities": Criterion("caps", "Add Capabilities", f"(?i:({_CAPS}))", _CONTAINER, negate=False),
    "Allow Privilege Escalation": _flag("Allow Privilege Escalation", _CONTAINER),
    "AppArmor Profile": Criterion("regex", "AppArmor Profile", context=_CONTAINER),
    "Automount Service Account Token": _flag("Automount Service Account Token", _CONTAINER),
    "CISA KEV": _image("plain", "CISA KEV", _BOOL, False, False),
    "CVE": _image("regex", "CVE"),
    "CVSS": _image("plain", "CVSS", _NUMBER, False),
    "Container CPU Limit": Criterion("plain", "CPU Cores Limit", _NUMBER, _CONTAINER, negate=False),
    "Container CPU Request": Criterion("plain", "CPU Cores Request", _NUMBER, _CONTAINER, negate=False),
    "Container Memory Limit": Criterion("plain", "Memory Limit (MB)", _NUMBER, _CONTAINER, negate=False),
    "Container Memory Request": Criterion("plain", "Memory Request (MB)", _NUMBER, _CONTAINER, negate=False),
    "Container Name": Criterion("regex", "Container Name", context=_CONTAINER),
    "Days Since CVE Fix Was Available": _image("days", "CVE Fix Available Timestamp", _WHOLE, False, False),
    "Days Since CVE Was First Discovered In Image": _image(
        "days", "First Image Occurrence Timestamp", _WHOLE, False, False
    ),
    "Days Since CVE Was First Discovered In System": _image(
        "days", "First System Occurrence Timestamp", _WHOLE, False, False
    ),
    "Days Since CVE Was Published": _image("days", "CVE Published On", _WHOLE, False, False),
    "Disallowed Annotation": Criterion("map", "Deployment Annotation", negate=False),
    "Disallowed Image Label": _image("map", "Image Label", _PAIR, False),
    "Dockerfile Line": _image("two", "Dockerfile Line", f"(?i:({_LINE}|^)=).*", False),
    "Drop Capabilities": Criterion("drop", "Drop Capabilities", f"(?i:(ALL|{_CAPS}))", _CONTAINER, negate=False),
    "EPSS": _image("percent", "EPSS Probability", _EPSS, False),
    "Environment Variable": Criterion(
        "three", "Environment Variable",
        "(?i:(UNSET|RAW|SECRET_KEY|CONFIG_MAP_KEY|FIELD|RESOURCE_FIELD|UNKNOWN|^)=[^=]*=.*)", _CONTAINER, negate=False,
    ),
    "Exposed Node Port": Criterion("plain", "Exposed Node Port", _NUMBER),
    "Exposed Port": Criterion("plain", "Port", _NUMBER, _PORT),
    "Exposed Port Protocol": Criterion("upper", "Port Protocol", context=_PORT),
    "File Operation": Criterion(
        "plain", "File Operation",
        "(?i:OPEN|CREATE|RENAME|UNLINK|OWNERSHIP_CHANGE|PERMISSION_CHANGE|XATTR_CHANGE)", kinds=(FILE,),
        sources=_BOTH,
    ),
    "File Path": Criterion("glob", "File Path", "/.*", kinds=(FILE,), sources=_BOTH, negate=False),
    "Fixable": _image("fixable", "Fixed By", _BOOL, False, False),
    "Fixed By": _image("fixed", "Fixed By"),
    "Has Egress Network Policy": _flag("Has Egress Network Policy", negate=True),
    "Has Ingress Network Policy": _flag("Has Ingress Network Policy", negate=True),
    "Host IPC": _flag("Host IPC"),
    "Host Network": _flag("Host Network"),
    "Host PID": _flag("Host PID"),
    "Image Age": _image("days", "Image Created Time", _WHOLE, False, False),
    "Image Component": _image("two", "Component And Version", _PAIR, False),
    "Image OS": _image("regex", "Image OS"),
    "Image Registry": Criterion("regex", "Image Registry", context=_IMAGE),
    "Image Remote": Criterion("regex", "Image Remote", context=_IMAGE),
    "Image Scan Age": _image("days", "Image Scan Time", _WHOLE, False, False),
    "Image Signature Verified By": _image(
        "lacks", "Image Signature Verified By",
        r"io\.stackrox\.signatureintegration\.[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        False,
    ),
    "Image Tag": Criterion("regex", "Image Tag", context=_IMAGE),
    "Image User": _image("regex", "Image User"),
    "Is Impersonated User": _runtime("plain", "Is Impersonated User", _BOOL, (AUDITED,), (AUDIT,), False, False),
    "Kubernetes API Verb": _runtime(
        "plain", "Kubernetes API Verb", "(?i:CREATE|DELETE|GET|PATCH|UPDATE)", (AUDITED,), (AUDIT,), False
    ),
    "Kubernetes Resource": _runtime("plain", "Kubernetes Resource", _EVENT_RESOURCE, _ASKED, _EITHER, False),
    "Kubernetes Resource Name": _runtime("plain", "Kubernetes Resource Name", _TEXT, (AUDITED,), (AUDIT,)),
    "Kubernetes User Groups": _runtime("plain", "Kubernetes User Groups", _K8S_NAME, _ASKED, _EITHER),
    "Kubernetes User Name": _runtime("plain", "Kubernetes User Name", _K8S_NAME, _ASKED, _EITHER),
    "Liveness Probe Defined": _flag("Liveness Probe Defined", _CONTAINER),
    "Minimum RBAC Permissions": Criterion(
        "atleast", "Service Account Permission Level",
        "(?i:DEFAULT|ELEVATED_IN_NAMESPACE|ELEVATED_CLUSTER_WIDE|CLUSTER_ADMIN)", several=False,
    ),
    "Mount Propagation": Criterion(
        "plain", "Mount Propagation", "(?i:NONE|HOSTTOCONTAINER|BIDIRECTIONAL)", _VOLUME
    ),
    "NVD CVSS": _image("plain", "NVD CVSS", _NUMBER, False),
    "Namespace": Criterion("regex", "Namespace"),
    "Port Exposure Method": Criterion(
        "plain", "Exposure Level", "(?i:UNSET|EXTERNAL|NODE|HOST|INTERNAL|ROUTE)", _PORT
    ),
    "Privileged Container": _flag("Privileged", _CONTAINER),
    "Process Ancestor": _runtime("regex", "Process Ancestor", _TEXT, (PROCESS,), _BOTH),
    "Process Arguments": _runtime("contains", "Process Arguments", _TEXT, (PROCESS,), _BOTH),
    "Process Name": _runtime("regex", "Process Name", _TEXT, (PROCESS,), _BOTH),
    "Process UID": _runtime("plain", "Process UID", _TEXT, (PROCESS,), _BOTH),
    "Read-Only Root Filesystem": _flag("Read Only Root Filesystem", _CONTAINER),
    "Readiness Probe Defined": _flag("Readiness Probe Defined", _CONTAINER, negate=True),
    "Replicas": Criterion("plain", "Replicas", _NUMBER, _CONTAINER),
    "Required Annotation": Criterion("required", "Deployment Annotation", _PAIR, negate=False),
    "Required Image Label": _image("required", "Image Label", _PAIR, False),
    "Required Label": Criterion("required", "Deployment Label", _PAIR, negate=False),
    "Runtime Class": Criterion("regex", "Runtime Class"),
    "Seccomp Profile Type": Criterion(
        "plain", "Seccomp Profile Type", "(?i:UNCONFINED|RUNTIME_DEFAULT|LOCALHOST)", _CONTAINER, several=False
    ),
    "Service Account": Criterion("regex", "Service Account"),
    "Severity": _image(
        "severity", "Severity", "(<|>|<=|>=)?[[:space:]]*(?i:UNKNOWN|LOW|MODERATE|IMPORTANT|CRITICAL)", False
    ),
    "Source IP Address": _runtime("plain", "Source IP Address", _IP, (AUDITED,), (AUDIT,)),
    "Unexpected Network Flow Detected": _runtime(
        "plain", "Not In Network Baseline", _BOOL, (FLOW,), (WORKLOAD,), False, False
    ),
    "Unexpected Process Executed": _runtime("plain", "Not In Baseline", _BOOL, (PROCESS,), (WORKLOAD,), False, False),
    "Unscanned Image": _image("nil", "Image Scan", _BOOL, False, False),
    "User Agent": _runtime("plain", "User Agent", _TEXT, (AUDITED,), (AUDIT,)),
    "Volume Destination": Criterion("regex", "Volume Destination", context=_VOLUME),
    "Volume Name": Criterion("regex", "Volume Name", context=_VOLUME),
    "Volume Source": Criterion("regex", "Volume Source", context=_VOLUME),
    "Volume Type": Criterion("regex", "Volume Type", context=_VOLUME),
    "Writable Host Mount": Criterion("hostmount", "", _BOOL, _VOLUME, negate=False, several=False),
    "Writable Mounted Volume": Criterion("not", "Volume ReadOnly", _BOOL, _VOLUME, negate=False, several=False),
}  # fmt: skip


class PolicyRefused(ValueError):
    """StackRox does not run this policy, and why."""


class Unsettled(Exception):
    """StackRox has an answer here that this module does not follow."""


# -- the values of a criterion -----------------------------------------------------------------------------------------


@lru_cache(maxsize=65536)
def _found(pattern: str, text: str) -> bool:
    try:
        return re2.matches(pattern, text)
    except re2.Re2Unsupported as exc:
        raise Unsettled(f"a pattern that is not followed here ({exc})") from exc


def _compiled(pattern: str) -> str:
    try:
        re2.compiled(pattern)
    except re2.Re2Error as exc:
        raise PolicyRefused(f"invalid regex: {exc}") from exc
    except re2.Re2Unsupported:
        pass  # Said when a text is asked about, and then of that text alone.
    return pattern


def whole_text(regex: str) -> str | None:
    """The pattern of ``CompileWholeStringMatcher``, or None where any text matches."""
    return None if regex == "" else _compiled(f"^(?i:{regex})$")


def _lower(text: str) -> str:
    if not text.isascii():
        raise Unsettled("letters past ASCII, whose lower case Go works out by another table")
    return text.lower()


def _ops(value: str) -> tuple[str, str]:
    for op in ("<=", ">=", "<", ">"):
        if value.startswith(op):
            return op, value[len(op) :].strip()
    return "", value


def _compare(op: str, a: float, b: float, near: float = 0.0) -> bool:
    if op == "<=":
        return a <= b
    if op == ">=":
        return a >= b
    if op == "<":
        return a < b
    if op == ">":
        return a > b
    return abs(a - b) < near if near else a == b


def _text_test(value: str) -> Any:
    negated = value.startswith("!")
    value = value[1:] if negated else value
    if value.startswith("r/"):
        value = value[2:]
        if value.startswith("c/"):
            pattern = None if value[2:] == "" else _compiled(f"(?i:{value[2:]})")
        else:
            pattern = whole_text(value)
        return lambda text: (pattern is None or _found(pattern, text)) != negated
    quoted = value.startswith('"')
    if quoted and len(value) > 1 and value.endswith('"'):
        inner = value[1:-1]
        if len(inner) > 1:
            return lambda text: (_lower(inner) == _lower(text)) != negated
        value = inner  # Go has taken the quotes off by then and goes on to the next kind.
    elif quoted:
        value = value[1:]
    if value.startswith("g/"):
        return _glob(value[2:], negated)
    return lambda text: (value == "*" or _lower(text).startswith(_lower(value))) != negated


def _glob(pattern: str, negated: bool = False) -> Any:
    try:
        doublestar.compiled(pattern)
    except doublestar.BadPattern as exc:
        raise PolicyRefused(f"a path that is no pattern: {exc}") from exc
    except doublestar.TooMany:
        pass  # Said when a path is asked about

    def test(text: str) -> bool:
        try:
            return doublestar.match(pattern, text) != negated
        except doublestar.TooMany as exc:
            raise Unsettled(f"a pattern that is not followed here ({exc})") from exc

    return test


_INT64 = 2**63
_DAY = 86400
#: Go counts the time that has gone by in 64 bits of nanoseconds.
_MOST_DAYS = 106751


def _days(value: str) -> Any:
    """``ForDays``: older than so many days, by the second."""
    if not re.fullmatch(r"[0-9]+", value, re.ASCII) or int(value) >= 2**31:
        raise PolicyRefused(f"{value!r} is no number of days")
    days = int(value)

    def test(age: float) -> bool:
        if days > _MOST_DAYS:
            raise Unsettled("more days than Go can count")
        return age > days * _DAY

    return test


def _number(value: str, kind: str) -> Any:
    op, rest = _ops(value)
    if kind == "float":
        if not re.fullmatch(r"[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)", rest, re.ASCII):
            raise PolicyRefused(f"{value!r} is not a number")
        held = float(rest)
        return lambda n: _compare(op, n, held, 1e-4)
    signed = r"[+-]?[0-9]+" if kind == "int" else r"[0-9]+"
    if not re.fullmatch(signed, rest, re.ASCII):
        raise PolicyRefused(f"{value!r} is not a whole number")
    n64 = int(rest)
    if not (-_INT64 <= n64 < _INT64 if kind == "int" else n64 < 2 * _INT64):
        raise PolicyRefused(f"{value!r} is out of range")
    return lambda n: _compare(op, n, n64)


def _true(value: str) -> bool:
    if value in ("1", "t", "T", "TRUE", "true", "True"):
        return True
    if value in ("0", "f", "F", "FALSE", "false", "False"):
        return False
    low = value.lower()
    if low and "true".startswith(low):
        return True
    if low and "false".startswith(low):
        return False
    raise PolicyRefused(f"{value!r} is neither true nor false")


def _enum(value: str, names: tuple[str, ...]) -> Any:
    if value in ("", "*"):
        return lambda n: True
    op, rest = _ops(value)
    low = [n.lower() for n in names]
    if rest.lower() in low:
        at = low.index(rest.lower())
        return lambda n: _compare(op, n, at)
    test = _text_test(rest)
    return lambda n: test(low[n])


_AND, _OR, _NOT = ",\t", ";\t", "!\t"


def _pairs(value: str) -> Any:
    """``mapeval.Matcher``: groups of ``key=value`` that have to be there and ``!key=value`` that must not."""
    groups: list[tuple[list[tuple[str | None, str | None]], list[tuple[str | None, str | None]]]] = []
    for part in value.split(_OR):
        have: list[tuple[str | None, str | None]] = []
        lack: list[tuple[str | None, str | None]] = []
        for p in part.split(_AND):
            if "=" not in p:
                raise PolicyRefused(f"invalid key-value expression: {p!r}")
            gone = p.startswith(_NOT)
            k, _, v = (p[len(_NOT) :] if gone else p).partition("=")
            (lack if gone else have).append((whole_text(k), whole_text(v)))
        groups.append((have, lack))

    def hits(pair: tuple[str | None, str | None], k: str, v: str) -> bool:
        return (pair[0] is None or _found(pair[0], k)) and (pair[1] is None or _found(pair[1], v))

    def test(held: Mapping[str, str]) -> bool:
        items = list(held.items())
        return any(
            all(any(hits(p, k, v) for k, v in items) for p in have) and not any(hits(p, k, v) for p in lack
                                                                              for k, v in items)
            for have, lack in groups
        )  # fmt: skip

    return test


@dataclass(frozen=True)
class Query:
    """What is asked of one place of the object (StackRox's ``FieldQuery``)."""

    label: str
    tests: tuple[Any, ...] = ()
    every: bool = False
    negate: bool = False
    name: str = ""
    values: tuple[str, ...] = ()


def _tests(values: Iterable[str], kind: str) -> tuple[Any, ...]:
    if kind in ("string", "strings"):
        return tuple(_text_test(v) for v in values)
    if kind == "bool":
        wanted = [_true(v) for v in values]
        return tuple((lambda b, w=w: b == w) for w in wanted)
    if kind in ("int", "uint", "float"):
        return tuple(_number(v, kind) for v in values)
    if kind == "map":
        return tuple(_pairs(v) for v in values)
    if kind == "days":
        return tuple(_days(v) for v in values)
    if kind == "nil":
        return tuple((lambda there: not there) for _ in values)
    return tuple(_enum(v, ENUMS[kind]) for v in values)


def f32(n: float) -> float:
    return float(struct.unpack("f", struct.pack("f", n))[0])


def _asked(c: Criterion, name: str, values: Sequence[str], every: bool, negate: bool, paths: Mapping[str, Any]
           ) -> list[Query]:  # fmt: skip
    def q(label: str, given: Sequence[str], every: bool = every, negate: bool = negate) -> Query:
        if label not in paths:
            raise PolicyRefused(f"{name!r} cannot be asked of {'a request' if paths is AUDIT_PATHS else 'this'}")
        return Query(label, _tests(given, paths[label][1]), every, negate, name, tuple(values))

    how = c.how
    if how.startswith("vuln "):
        asked = _asked(replace(c, how=how[5:]), name, values, every, negate, paths)
        return [*asked, q("CVE Snoozed", ["false"], False, False), q("Vulnerability State", ["OBSERVED"], False, False)]
    if how in ("plain", "days"):
        return [q(c.label, values)]
    if how == "regex":
        return [q(c.label, [v if v.startswith("r/") else "r/" + v for v in values])]
    if how == "contains":
        return [q(c.label, ["r/c/" + (v[2:] if v.startswith("r/") else v) for v in values])]
    if how == "upper":
        return [q(c.label, [v.upper() for v in values])]
    if how == "caps":
        return [q(c.label, [f'"{v}"' for v in values], negate=False)]
    if how == "drop":
        exact = [q(c.label, [f'"{v}"' for v in values], negate=True)]
        return exact if "ALL" in values else [q(c.label, ["ALL"], False, True), *exact]
    if how == "atleast":
        return [q(c.label, [">=" + v for v in values])]
    if how == "map":
        return [q(c.label, ["=".join((k, v)) for k, _, v in (x.partition("=") for x in values)])]
    if how == "required":
        lacks = [_NOT + "=".join((k, v)) for k, _, v in (x.partition("=") for x in values)]
        return [q(c.label, [_AND.join(lacks)] if not every and len(lacks) > 1 else lacks)]
    if how == "fixed":
        return [q(c.label, ["r/" + (".+" if v == ".*" else v.removeprefix("r/")) for v in values])]
    if how == "fixable":
        return [q(c.label, ["r/.+" if _true(values[0]) else "r/^$"])]
    if how == "severity":
        return [q(c.label, [v + "_VULNERABILITY_SEVERITY" for v in values])]
    if how == "percent":
        out = []
        for v in values:
            op, number = _ops(v.strip())
            out.append(f"{op}{f32(int(number) / 100)!r}")
        return [q(c.label, out)]
    if how == "lacks":  # Nobody of those named has signed it
        return [q(c.label, values, False, True)]
    if how == "nil":
        return [q(c.label, ["-"], False, not _true(values[0]))]
    if how == "glob":
        return [q(c.label, [v if v.startswith("g/") else "g/" + v for v in values])]
    if how in ("two", "three"):
        out = []
        size = 2 if how == "two" else 3
        for v in values:
            parts = v.split("=", size - 1)
            if len(parts) != size:
                raise PolicyRefused("invalid group: no queries formed")
            out.append("r/" + "\t".join(f"({p or '.*'})" for p in parts))
        return [q(c.label, out, negate=False)]
    if how == "not":
        return [q(c.label, ["false" if _true(v) else "true" for v in values], False)]
    if how == "hostmount":
        return [q("Volume ReadOnly", ["false" if _true(values[0]) else "true"], False, False),
                q("Volume Type", ["HostPath"], False, False)]  # fmt: skip
    raise PolicyRefused(f"{name!r} is not asked here")


# -- one policy --------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Section:
    name: str
    queries: tuple[Query, ...]
    context: tuple[str, ...]
    #: Those of the criteria that the image has to answer, and a manifest does not hold.
    image: tuple[str, ...]
    #: Those about files that were opened or changed.
    files: tuple[str, ...]
    kinds: frozenset[str]
    #: Criteria no value of which can ever be true.
    never: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scope:
    cluster: str = ""
    cluster_label: tuple[str | None, str | None] | None = None
    namespace: str | None = None
    namespace_label: tuple[str | None, str | None] | None = None
    label: tuple[str | None, str | None] | None = None


@dataclass(frozen=True)
class Exclusion:
    name: str
    scope: Scope | None = None
    deployment: str | None = None
    kinds: tuple[str, ...] = ()
    expires: dt.datetime | None = None
    #: A pattern Go refuses: StackRox then holds the exclusion to match nothing.
    broken: bool = False


@dataclass(frozen=True)
class Policy:
    name: str
    id: str
    severity: str
    disabled: bool
    stages: tuple[str, ...]
    source: str
    actions: tuple[str, ...]
    sections: tuple[Section, ...]
    #: The same sections with the paths of a request in the audit log.
    scopes: tuple[Scope, ...]
    exclusions: tuple[Exclusion, ...]
    #: Images that no build is held to: what the full name begins with, and until when
    images: tuple[tuple[str, dt.datetime | None], ...]
    skip_init: bool = False
    skip_regular: bool = False
    #: SKIP_BASE or SKIP_APP: the layers of an image that are left out
    layers: str = ""
    notes: tuple[str, ...] = ()
    raw: Obj = field(default_factory=dict, compare=False, repr=False)

    @property
    def paths(self) -> Mapping[str, tuple[str, str]]:
        return _paths(self.source, any(s.files for s in self.sections))


def _list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise PolicyRefused(f"{what} is not a list")
    return value


def _dict(value: Any, what: str) -> Obj:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyRefused(f"{what} is not a mapping")
    return value


def _str(value: Any, what: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise PolicyRefused(f"{what} is not text")
    return value


def _bool(value: Any, what: str) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise PolicyRefused(f"{what} is neither true nor false")
    return value


def _get(o: Obj, camel: str) -> Any:
    """A field as protobuf's JSON has it: camelCase, or the name it has in the proto. Both at once is refused."""
    snake = re.sub(r"[A-Z]", lambda m: "_" + m.group(0).lower(), camel)
    if snake != camel and camel in o and snake in o:
        raise PolicyRefused(f"{camel} is given twice")
    return o[camel] if camel in o else o.get(snake)


def _label(value: Any, what: str) -> tuple[str | None, str | None] | None:
    if value is None:
        return None
    o = _dict(value, what)
    return whole_text(_str(o.get("key"), what)), whole_text(_str(o.get("value"), what))


def _scope(value: Any, what: str) -> Scope:
    o = _dict(value, what)
    return Scope(
        _str(o.get("cluster"), what),
        _label(_get(o, "clusterLabel"), what),
        whole_text(_str(o.get("namespace"), what)),
        _label(_get(o, "namespaceLabel"), what),
        _label(o.get("label"), what),
    )


_TIME = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)\Z", re.ASCII)


def when(text: Any, what: str) -> dt.datetime:
    m = _TIME.match(text) if isinstance(text, str) else None
    if m is None:
        raise PolicyRefused(f"{what} is not a time")
    try:
        zone = "+00:00" if m.group(4) == "Z" else m.group(4)
        return dt.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{(m.group(3) or '.0')[:7]}{zone}")
    except ValueError as exc:
        raise PolicyRefused(f"{what} is not a time") from exc


def _image_exclusion(value: Any) -> tuple[str, dt.datetime | None] | None:
    """``matchesImageExclusion``: what the name of an image begins with, for it to be left out of a build's check."""
    o = _dict(value, "an exclusion")
    if o.get("image") is None:
        return None
    begins = _str(_dict(o["image"], "an exclusion's image").get("name"), "an exclusion's image")
    return begins, None if o.get("expiration") is None else when(o["expiration"], "an exclusion's expiration")


def _exclusion(value: Any) -> Exclusion | None:
    """One exclusion, or None where it is about images only: StackRox does not hold workloads to those."""
    o = _dict(value, "an exclusion")
    name = _str(o.get("name"), "an exclusion's name")
    expires = None if o.get("expiration") is None else when(o["expiration"], "an exclusion's expiration")
    kinds = _get(o, "excludeByKind")
    if kinds is not None:
        words = _list(_dict(kinds, "excludeByKind").get("kinds"), "excludeByKind.kinds")
        known = {"JOB": "Job", "CRON_JOB": "CronJob"}
        if not words or any(not isinstance(w, str) or w not in known for w in words):
            raise PolicyRefused("exclude_by_kind names a kind of workload that StackRox does not know, or none")
        return Exclusion(name, kinds=tuple(known[w] for w in words), expires=expires)
    if o.get("deployment") is None:
        return None
    d = _dict(o["deployment"], "an exclusion's deployment")
    who, broken = _str(d.get("name"), "an exclusion's deployment"), False
    pattern: str | None = None
    try:
        pattern = whole_text(who)
    except PolicyRefused:
        broken = True
    scope = None if d.get("scope") is None else _scope(d["scope"], "an exclusion's scope")
    return Exclusion(name, scope, pattern, expires=expires, broken=broken)


def _values(group: Obj, name: str) -> list[str]:
    out = []
    for v in _list(group.get("values"), f"the values of {name}"):
        out.append(_str(_dict(v, f"a value of {name}").get("value"), f"a value of {name}"))
    return out


def _file_path(value: str) -> bool:
    return value.startswith("/") and ".." not in value.split("/")


def _section(raw: Any, source: str) -> tuple[Section, set[str]]:
    o = _dict(raw, "a section")
    where = _str(_get(o, "sectionName"), "a section's name")
    groups = _list(_get(o, "policyGroups"), "a section's policyGroups")
    seen: set[str] = set()
    queries: list[Query] = []
    context: list[str] = []
    image: list[str] = []
    files: list[str] = []
    kinds: set[str] = set()
    given = [(_str(_get(g, "fieldName"), "a fieldName"), g) for g in (_dict(x, "a policy group") for x in groups)]
    paths = _paths(source, any(name in ("File Path", "File Operation") for name, _ in given))
    for name, g in given:
        c = CRITERIA.get(name)
        if c is None:
            raise PolicyRefused(f"policy criteria name {name[:80]!r} is invalid")
        if c.sources and source not in c.sources:
            raise PolicyRefused(f"{name!r} is not supported for event source {source or 'NOT_APPLICABLE'!r}")
        values = _values(g, name)
        if not values:
            raise PolicyRefused(f"no values for field {name!r}")
        if name in seen:
            raise PolicyRefused(f"field name {name!r} found in multiple groups")
        seen.add(name)
        operator = _get(g, "booleanOperator")
        if operator not in (None, "OR", "AND", 0, 1):
            raise PolicyRefused("a booleanOperator is neither OR nor AND")
        every, negate = operator in ("AND", 1), _bool(g.get("negate"), "negate")
        if negate and not c.negate:
            raise PolicyRefused(f"policy criteria {name!r} cannot be negated")
        if len(values) > 1 and not c.several:
            raise PolicyRefused(f"policy criteria {name!r} does not support more than one value")
        if every and name == "Image Signature Verified By":
            raise PolicyRefused(f"operator AND is not allowed for field {name!r}")
        valid = _AUDIT_RESOURCE if name == "Kubernetes Resource" and source == AUDIT else c.valid
        for v in values:
            if name == "File Path":
                good = _file_path(v)
            else:
                try:
                    good = _found(f"((?m)^{valid}$)", v)
                except Unsettled:
                    good = True  # Text past ASCII: StackRox may refuse it, and what it then says is nothing worse.
            if not good:
                raise PolicyRefused(f"policy criteria {name!r} has an invalid value {v[:60]!r}")
        kinds.update(c.kinds)
        if c.image:
            image.append(name)
        if FILE in c.kinds:
            files.append(name)
        queries += _asked(c, name, values, every, negate, paths)
        context += c.context if source != AUDIT else ()
    if source == AUDIT and not {"Kubernetes Resource", "Kubernetes API Verb"} <= seen:
        raise PolicyRefused("a policy on the audit log needs Kubernetes Resource and Kubernetes API Verb")
    if source == NODE and "File Path" not in seen:
        raise PolicyRefused("a policy on events of a node needs File Path")
    if seen & {"Kubernetes User Name", "Kubernetes User Groups"} and "Kubernetes Resource" not in seen:
        raise PolicyRefused("a section with a Kubernetes user must also contain Kubernetes Resource")
    if "File Operation" in seen and "File Path" not in seen:
        raise PolicyRefused("a section with File Operation must also contain File Path")
    if not groups:
        raise PolicyRefused("a section without criteria")
    asked = {q.label for q in queries}
    extra = tuple(dict.fromkeys(x for x in context if x not in asked))
    never = tuple(dict.fromkeys(q.name for q in queries if _never(q, paths)))
    made = Section(where, tuple(queries), extra, tuple(image), tuple(files), frozenset(kinds), never)
    return made, seen


def _paths(source: str, files: bool) -> Mapping[str, tuple[str, str]]:
    if source == AUDIT:
        return AUDIT_PATHS
    return NODE_PATHS if source == NODE else FILE_PATHS if files else PATHS


def _never(q: Query, paths: Mapping[str, tuple[str, str]]) -> bool:
    """Whether no value there is can satisfy this, which StackRox takes without a word."""
    names = ENUMS.get(paths[q.label][1])
    if names is None:
        return False
    try:
        return not any(_holds(q, n, paths[q.label][1]) for n in range(len(names)))
    except Unsettled:
        return False


_LAYERS = {None: "", "SKIP_NONE": "", 0: "", "SKIP_BASE": "SKIP_BASE", 1: "SKIP_BASE", "SKIP_APP": "SKIP_APP",
           2: "SKIP_APP"}  # fmt: skip
STAGES = {"DEPLOY": "DEPLOY", "BUILD": "BUILD", "RUNTIME": "RUNTIME", 0: "DEPLOY", 1: "BUILD", 2: "RUNTIME"}
SOURCES = {None: "", "NOT_APPLICABLE": "", 0: "", WORKLOAD: WORKLOAD, 1: WORKLOAD, AUDIT: AUDIT, 2: AUDIT,
           NODE: NODE, 3: NODE}  # fmt: skip


def read_policy(raw: Any) -> Policy:
    """One policy of an export. :class:`PolicyRefused` where StackRox would not run it."""
    o = _dict(raw, "a policy")
    name = _str(o.get("name"), "the policy's name")
    if not name:
        raise PolicyRefused("no name specified")
    version = _str(_get(o, "policyVersion"), "policyVersion")
    if version != "1.1":
        raise PolicyRefused(f"only policies of version 1.1 are run, and this one says {version[:20] or 'nothing'!r}")
    given = _list(_get(o, "lifecycleStages"), "lifecycleStages")
    if any(isinstance(x, bool) or not isinstance(x, str | int) or x not in STAGES for x in given):
        raise PolicyRefused("a lifecycle stage that StackRox does not know")
    stages = tuple(dict.fromkeys(STAGES[x] for x in given))
    event = _get(o, "eventSource")
    if isinstance(event, bool) or not (event is None or isinstance(event, str | int)) or event not in SOURCES:
        raise PolicyRefused("an event source that StackRox does not know")
    source = SOURCES[event]
    sections, notes = [], []
    for s in _list(_get(o, "policySections"), "policySections"):
        section, _ = _section(s, source)
        sections.append(section)
    if not sections:
        raise PolicyRefused("no policy sections")
    if "RUNTIME" in stages:
        _one_kind(sections, source, name)
    elif not stages:
        raise PolicyRefused("no lifecycle stage, so nothing is ever asked")
    actions = _list(_get(o, "enforcementActions"), "enforcementActions")
    scopes = tuple(_scope(s, "a scope") for s in _list(o.get("scope"), "scope"))
    exclusions = tuple(x for x in map(_exclusion, _list(o.get("exclusions"), "exclusions")) if x is not None)
    skip = _dict(_get(o, "evaluationFilter"), "evaluationFilter")
    types = _list(_get(skip, "skipContainerTypes"), "skipContainerTypes")
    if any(t not in ("INIT", "REGULAR", 0, 1) or isinstance(t, bool) for t in types):
        raise PolicyRefused("a type of container that StackRox does not know")
    if isinstance(_get(skip, "skipImageLayers"), bool) or _get(skip, "skipImageLayers") not in _LAYERS:
        raise PolicyRefused("a choice of layers that StackRox does not know")
    notes += [f"an exclusion has a name that Go cannot read as a pattern, and excludes nothing: {x.name[:80]}"
              for x in exclusions if x.broken]  # fmt: skip
    return Policy(
        name=name,
        id=_str(o.get("id"), "the policy's id"),
        severity=_str(o.get("severity"), "severity"),
        disabled=_bool(o.get("disabled"), "disabled"),
        stages=stages,
        source=source,
        actions=tuple(str(a) for a in actions),
        sections=tuple(sections),
        scopes=scopes,
        exclusions=exclusions,
        images=tuple(x for x in map(_image_exclusion, _list(o.get("exclusions"), "exclusions")) if x is not None),
        skip_init=any(t in ("INIT", 1) for t in types),
        skip_regular=any(t in ("REGULAR", 0) for t in types),
        layers=_LAYERS[_get(skip, "skipImageLayers")],
        notes=tuple(notes),
        raw=o,
    )


def _one_kind(sections: Sequence[Section], source: str, name: str) -> None:
    """StackRox holds a runtime policy to one kind of event, and refuses one with none or two."""
    refused = PolicyRefused(f"incorrect sections for a runtime policy {name!r}: exactly one kind of event is needed")
    if source == AUDIT:
        return
    if source == NODE:
        return
    if source != WORKLOAD:
        raise refused
    kinds: set[str] = set()
    for s in sections:
        if FILE in s.kinds:
            kinds.add(FILE)
        elif PROCESS in s.kinds:
            kinds.add(PROCESS)
        kinds.update(s.kinds & {KUBE, FLOW})
    if len(kinds) != 1:
        raise refused


# -- deciding ----------------------------------------------------------------------------------------------------------


def _reach(value: Any, steps: tuple[str, ...], at: Path, out: list[tuple[Path, Any]]) -> None:
    if isinstance(value, Unseen):
        out.append(((*at, *steps), value))  # All that is asked below it meets in one place
    elif not steps:
        out.append((at, value))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _reach(v, steps, (*at, i), out)
    elif isinstance(value, dict) and value.get(steps[0]) is not None:
        _reach(value[steps[0]], steps[1:], (*at, steps[0]), out)


@lru_cache(maxsize=256)
def _steps(path: str) -> tuple[str, ...]:
    return tuple(path.split("."))


def _holds(q: Query, value: Any, kind: str, perhaps: bool = False) -> list[Any]:
    """The values here that satisfy the query, or nothing (``combineMatchersIntoEvaluator`` and its negation).

    With ``perhaps`` a part that the input does not hold satisfies what is asked of it."""
    if isinstance(value, Unseen):
        found = _holds(q, value.said, kind) if value.said else []
        return found or ([value] if perhaps else [])
    if kind == "strings":
        if gone := [v for v in value if isinstance(v, Unseen)]:
            rest = _holds(q, [v for v in value if not isinstance(v, Unseen)], kind) if len(gone) < len(value) else []
            return rest or (gone if perhaps else [])
        items: list[Any] = list(value) or ["<empty>"]
        empty = not value
    else:
        items, empty = [value], False
        if kind in ENUMS and value == 0 and ENUMS[kind][0].lower().startswith("unset"):
            return []
    found = []
    missed = False
    for test in q.tests:
        hits = [False if empty else bool(test(x)) for x in items]
        if q.negate:
            found += [x for x, hit in zip(items, hits, strict=True) if not hit]
            if any(hits) and not q.every:
                return []
            missed = missed or not any(hits)
        else:
            found += [x for x, hit in zip(items, hits, strict=True) if hit]
            if not any(hits) and q.every:
                return []
    if q.negate and not missed:
        return []
    return found


class _Tree:
    """``pathutil.tree``: the parts of the object where all that was asked so far has matched."""

    __slots__ = ("kids", "values")

    def __init__(self) -> None:
        self.kids: dict[str | int, _Tree] = {}
        self.values: dict[str, list[Any]] = {}

    def add(self, path: Path, label: str, values: list[Any]) -> None:
        at = self
        for step in path:
            at = at.kids.setdefault(step, _Tree())
        at.values[label] = values

    def merge(self, other: _Tree) -> None:
        self.values.update(other.values)
        for key in list(self.kids):
            if key in other.kids:
                self.kids[key].merge(other.kids[key])
            elif isinstance(key, int):
                del self.kids[key]
        for key, kid in other.kids.items():
            if key not in self.kids and not isinstance(key, int):
                self.kids[key] = kid

    def has(self, path: Path) -> bool:
        at: _Tree | None = self
        for step in path:
            at = at.kids.get(step) if at is not None else None
        return at is not None

    def rows(self, held: dict[str, list[Any]], out: list[dict[str, list[Any]]]) -> None:
        self._gather(held)
        if not self.kids:
            out.append(held)
            return
        for kid in self.kids.values():
            kid.rows(dict(held), out)

    def _gather(self, into: dict[str, list[Any]]) -> None:
        into.update(self.values)
        for key, kid in self.kids.items():
            if not isinstance(key, int):
                kid._gather(into)


def _match(queries: Iterable[Query], context: Iterable[str], o: Obj, paths: Mapping[str, tuple[str, str]],
           perhaps: bool = False) -> list[dict[str, list[Any]]] | None:  # fmt: skip
    """Where every query matches in the same part of the object, or None."""
    found: dict[str, list[tuple[Path, list[Any]]]] = {}
    for q in queries:
        where, kind = paths[q.label]
        spots: list[tuple[Path, Any]] = []
        _reach(o, _steps(where), (), spots)
        hits = [(at, got) for at, value in spots if (got := _holds(q, value, kind, perhaps))]
        if not hits:
            return None
        found.setdefault(q.label, []).extend(hits)
    for label in context:
        spots = []
        _reach(o, _steps(paths[label][0]), (), spots)
        if not spots:
            return None
        found.setdefault(label, []).extend((at, value if isinstance(value, list) else [value]) for at, value in spots)
    tree = _Tree()
    for label, hits in found.items():
        part = _Tree()
        for at, values in hits:
            part.add(at[:-1], label, values)
        tree.merge(part)
    if not all(any(tree.has(at[:-1]) for at, _ in hits) for hits in found.values()):
        return None
    rows: list[dict[str, list[Any]]] = []
    tree.rows({}, rows)
    return rows


@dataclass
class Answer:
    word: str
    #: What matched, one row for each part of the object.
    rows: list[dict[str, list[Any]]] = field(default_factory=list)
    section: str = ""
    #: What the answer hangs on that the input does not hold.
    missing: list[str] = field(default_factory=list)


#: What a workload's own file does not settle, because another object may add to it.
_NETWORK = {
    "Has Ingress Network Policy": "HasIngressNetworkPolicy",
    "Has Egress Network Policy": "HasEgressNetworkPolicy",
}
_EXPOSED = frozenset({"Exposed Node Port", "Exposure Level", "Port", "Port Protocol"})
_NEEDS = {
    "Has Ingress Network Policy": "every NetworkPolicy of the namespace",
    "Has Egress Network Policy": "every NetworkPolicy of the namespace",
    "Service Account Permission Level": "every Role and binding of the cluster",
    "Exposed Node Port": "every Service and Route of the namespace",
    "Exposure Level": "every Service and Route of the namespace",
    "Port": "every Service and Route of the namespace",
    "Port Protocol": "every Service and Route of the namespace",
}


def _open(q: Query, o: Obj, rows: list[dict[str, list[Any]]] | None) -> tuple[bool, bool]:
    """Whether a match of this query is one whatever else there is, and whether a miss is."""
    if q.label in _NETWORK:
        known = bool((o.get("NetworkPoliciesApplied") or {}).get(_NETWORK[q.label]))
        return known, known
    if q.label == "Service Account Permission Level":
        level = int(o.get("ServiceAccountPermissionLevel") or 0)
        reached = all(level >= ENUMS["permission"].index(v.upper()) for v in q.values)
        return reached, reached
    return True, q.label not in _EXPOSED


def _unseen(s: Section, rows: Iterable[Mapping[str, Sequence[Any]]]) -> list[str]:
    """What the input does not hold of the parts that could match, by the criterion that asks for it."""
    names = {q.label: q.name for q in reversed(s.queries)}
    return list(dict.fromkeys(f"{names[label]}: {v.why}" for row in rows for label, values in row.items()
                              if label in names for v in values if isinstance(v, Unseen)))  # fmt: skip


def _seen(rows: Iterable[dict[str, list[Any]]]) -> list[dict[str, list[Any]]]:
    held = ({label: [v for v in values if not isinstance(v, Unseen)] for label, values in row.items()} for row in rows)
    return [row for row in held if any(row.values())]


def _ask(s: Section, o: Obj, paths: Mapping[str, tuple[str, str]], complete: bool, more: Sequence[str]) -> Answer:
    missing = list(more)
    sure, held = [], []
    lacks: list[str] = []
    for q in s.queries:
        whole = complete and (q.label != "Service Account Permission Level" or o.get("PermissionsWhole", True))
        hit, miss = (True, True) if whole or paths is AUDIT_PATHS else _open(q, o, None)
        if hit:
            sure.append(q)
        if hit and miss:
            held.append(q)
        elif not (hit and miss):
            lacks.append(f"{q.name}: {_NEEDS[q.label]}")
    context = [c for c in s.context if c not in _EXPOSED or complete or any(q.label in _EXPOSED for q in sure)]
    if len(sure) == len(s.queries):
        rows = _match(sure, s.context, o, paths)
        if rows is not None:
            return Answer(UNKNOWN, rows, s.name, missing) if missing else Answer(YES, rows, s.name)
        if (rows := _match(sure, s.context, o, paths, True)) is not None:
            return Answer(UNKNOWN, _seen(rows), s.name, list(dict.fromkeys(missing + _unseen(s, rows))))
    if not lacks:
        return Answer(NO)
    context = [c for c in context if c not in _EXPOSED]
    rows = _match(held, context, o, paths, True)
    if rows is None and (held or context):
        return Answer(NO)
    return Answer(UNKNOWN, [], s.name, list(dict.fromkeys(missing + lacks + _unseen(s, rows or []))))


def _cut(o: Obj, skip: str) -> tuple[Obj, str]:
    """The object without the layers of each image that the policy leaves out (``filterSingleImageByLayer``), and why
    that is not known. Without a base image nothing is left out."""
    why = ""
    containers = []
    for box in o.get("Containers") or []:
        c = box
        image = c.get("Image") or {}
        base = image.get("BaseImageInfo")
        if isinstance(base, Unseen):
            why = base.why
        elif base:

            def keep(at: int | None, end: int | None) -> bool:
                return at is None or end is None or (at > end if skip == "SKIP_BASE" else at <= end)

            ends = [b["history"] for b in base if b["history"] is not None]
            meta, scan = image["Metadata"], image["Scan"]
            if isinstance(meta, dict) and meta:
                lines = [x for i, x in enumerate(meta["V1"]["Layers"]) if keep(i, max(ends) if ends else None)]
                meta = {"V1": {**meta["V1"], "Layers": lines}}
            if isinstance(scan, dict):
                scan = {**scan, "Components": [x for x in scan["Components"] if isinstance(x, Unseen)
                                               or keep(x["LayerIndex"], base[0]["layer"])]}  # fmt: skip
            c = {**c, "Image": {**image, "Metadata": meta, "Scan": scan}}
        containers.append(c)
    return ({**o, "Containers": containers} if containers else o), why


def decide(p: Policy, o: Obj, *, complete: bool = False, kind: str = "", missing: Mapping[str, str] | None = None
           ) -> Answer:  # fmt: skip
    """What the policy says of the object. ``kind`` keeps to the sections about one kind of event, as StackRox does.

    ``missing`` names criteria that the event at hand does not settle (a sensor that gave no user), with the reason.
    """
    if p.skip_init or p.skip_regular:
        left = [c for c in o.get("Containers") or []
                if not (p.skip_init if c.get("Type") == "INIT" else p.skip_regular)]  # fmt: skip
        o = {**o, "Containers": left}
    unknown: list[Answer] = []
    open_end = ""
    if p.layers:
        o, open_end = _cut(o, p.layers)
    for s in p.sections:
        if kind and kind not in s.kinds:
            continue
        gone = {q.name: missing[q.name] for q in s.queries if missing and q.name in missing}
        asked = s if not gone else Section(
            s.name, tuple(q for q in s.queries if q.name not in gone), s.context, s.image, s.files, s.kinds, s.never
        )  # fmt: skip
        try:
            a = _ask(asked, o, p.paths, complete, [f"{n}: {why}" for n, why in gone.items()])
        except Unsettled as exc:
            a = Answer(UNKNOWN, [], s.name, [str(exc)])
        if a.word == YES and s.image and open_end:
            a = Answer(UNKNOWN, a.rows, a.section, [f"{s.image[0]}: {open_end}"])
        if a.word == YES:
            return a
        if a.word == UNKNOWN:
            unknown.append(a)
    if unknown:
        reasons = list(dict.fromkeys(m for a in unknown for m in a.missing))
        return Answer(UNKNOWN, unknown[0].rows, unknown[0].section, reasons)
    return Answer(NO)


# -- whom a policy is about --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Place:
    """What a scope is held to: a workload, or the object of a request."""

    #: Empty where only the pod is known, and not what made it. The name and the labels are None then.
    kind: str
    namespace: str
    name: str | None = ""
    labels: Mapping[str, str] | None = field(default_factory=dict)
    #: The labels of the namespace, or None where the namespace is not among the files.
    space: Mapping[str, str] | None = None
    #: The id StackRox has for the cluster, where it was given.
    cluster: str = ""
    request: bool = False


def _labelled(want: tuple[str | None, str | None] | None, have: Mapping[str, str] | None) -> bool | None:
    if want is None:
        return True
    if have is None:
        return None
    return any((want[0] is None or _found(want[0], k)) and (want[1] is None or _found(want[1], v))
               for k, v in have.items())  # fmt: skip


def _all(parts: Iterable[bool | None]) -> bool | None:
    held = list(parts)
    return False if False in held else None if None in held else True


def _within(s: Scope | None, at: Place) -> bool | None:
    if s is None:
        return True
    cluster: bool | None = True if not s.cluster else (None if not at.cluster else s.cluster == at.cluster)
    named = s.namespace is None or _found(s.namespace, at.namespace)
    if at.request:
        if not at.namespace:
            return _all([cluster, _labelled(s.cluster_label, None)])
        return _all([cluster, _labelled(s.cluster_label, None), named, _labelled(s.namespace_label, at.space)])
    return _all([cluster, _labelled(s.cluster_label, None), named, _labelled(s.namespace_label, at.space),
                 _labelled(s.label, at.labels)])  # fmt: skip


def applies(p: Policy, at: Place, now: dt.datetime) -> tuple[bool | None, str]:
    """Whether the policy is about this at all, and the exclusion that says it is not."""
    try:
        inside: bool | None = True
        if p.scopes:
            held = [_within(s, at) for s in p.scopes]
            inside = True if True in held else None if None in held else False
        if inside is False:
            return False, ""
        unsure = False
        for x in p.exclusions:
            if (x.broken and not at.request) or (x.expires is not None and x.expires < now):
                continue
            if x.kinds:
                if not at.request and at.kind in x.kinds:
                    return False, x.name
                unsure = unsure or not (at.request or at.kind)
                continue
            named: bool | None = True
            if not at.request and x.deployment is not None:
                named = None if at.name is None else _found(x.deployment, at.name)
            hit = _all([named, _within(x.scope, at)])
            if hit:
                return False, x.name
            unsure = unsure or hit is None
        return (None if unsure or inside is None else True), ""
    except Unsettled:
        return None, ""
