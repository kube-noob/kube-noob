"""``kube-noob posture kubelet``: what a node's kubelet really runs with, and where each setting comes from (G653).

A kubelet has up to three sources, and the last one wins (cmd/kubelet/app/server.go, read at v1.35.0):

1. the file that ``--config`` names. A setting it leaves out takes the file format's default, which is the safe one.
   Without ``--config`` the defaults are those of the command line, and they are open to everybody: requests without a
   sign-in, ``AlwaysAllow``, and the read-only port 10255;
2. the files under the directory that ``--config-dir`` names, in the order of their names, folders too, and only those
   that end in ``.conf``. Each is merged over the one before (RFC 7386);
3. the flags. ``--feature-gates`` is added to the file's, and every other flag replaces the file's value.

``--seccomp-default`` is a setting of its own beside the file's: either turns it on, and ``/configz`` shows only the
file's.

This reads copies of those, says what they add up to, what of them does not count, and whether the running kubelet and
what was declared for the node say the same. It reads files only. A kubelet reads its files when it starts and not
later, so without the answer of ``/configz`` nothing here is about the one that runs.
"""

from __future__ import annotations

import base64
import binascii
import csv
import gzip
import hashlib
import io
import posixpath
import re
import shlex
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_to_bytes

from kube_noob import nodes
from kube_noob.yamlio import Document, load_documents

Obj = dict[str, Any]
Path = tuple[str, ...]

_DOC = "https://kubernetes.io/docs/tasks/administer-cluster/kubelet-config-file/"
_FLAG_DOC = "https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet/"
_ORDER = ("critical", "high", "medium", "low")
_DEFAULT, _OPEN_DEFAULT = "default of the file format", "default of the command line"
_DEFAULTED = (_DEFAULT, _OPEN_DEFAULT)
#: Where OpenShift's MachineConfig puts the kubelet's file
_OPENSHIFT = "/etc/kubernetes/kubelet.conf"
_LARGEST = 1 << 20
#: Settings that are a path, which a file may write from its own directory
_PLACES = {
    "staticPodPath", "clientCAFile", "tlsCertFile", "tlsPrivateKeyFile", "resolvConf", "podLogsDir", "volumePluginDir",
}  # fmt: skip

_LIMITS = [
    "The three sources are read as Kubernetes 1.32 and later do. In 1.30 and 1.31 an empty value in a drop-in file is "
    "not the default, and before that a drop-in directory was not read, or only with an environment variable.",
    "If the directory that --config-dir names is itself a link, the kubelet reads nothing in it. A copy hides that.",
    "It knows the settings and flags of Kubernetes 1.35. A distribution can add its own.",
    "It says what the copies say: whether they are the files the kubelet is started with is up to you.",
    "Whether a value is one the kubelet accepts is not checked, except for the settings that are judged.",
]

# -- the settings ------------------------------------------------------------------------------------------------------

_AUTH, _MODE = ("authentication", "anonymous", "enabled"), ("authorization", "mode")
_WEBHOOK, _PORT = ("authentication", "webhook", "enabled"), ("readOnlyPort",)
_SECCOMP = ("seccompDefault",)
#: What the settings that are judged and compared are when no source names them, in a file's format
_DEFAULTS: dict[Path, Any] = {
    _AUTH: False, _WEBHOOK: True, _MODE: "Webhook", _PORT: 0, _SECCOMP: False, ("address",): "0.0.0.0",  # noqa: S104
    ("authentication", "x509", "clientCAFile"): "", ("podPidsLimit",): -1, ("protectKernelDefaults",): False,
    ("makeIPTablesUtilChains",): True, ("rotateCertificates",): False, ("serverTLSBootstrap",): False,
    ("tlsMinVersion",): "", ("allowedUnsafeSysctls",): [], ("staticPodURL",): "", ("enableDebuggingHandlers",): True,
    ("streamingConnectionIdleTimeout",): "4h0m0s", ("enableProfilingHandler",): True,
}  # fmt: skip
#: The default of evictionHard, as far as it is the same in every version
_THRESHOLDS = {"memory.available": "100Mi", "nodefs.available": "10%"}
#: Settings for which a file's 0, 0s or "" is the same as leaving them out, and what the kubelet then takes. kubeadm
#: writes many of them so. For the others a 0 is a 0. A flag's 0 counts for all.
_EMPTY: dict[Path, Any] = {
    ("syncFrequency",): "1m0s", ("fileCheckFrequency",): "20s", ("httpCheckFrequency",): "20s",
    ("address",): "0.0.0.0", ("port",): 10250, _MODE: "Webhook",  # noqa: S104
    ("authentication", "webhook", "cacheTTL"): "2m0s", ("authorization", "webhook", "cacheAuthorizedTTL"): "5m0s",
    ("authorization", "webhook", "cacheUnauthorizedTTL"): "30s", ("registryBurst",): 10, ("eventBurst",): 100,
    ("healthzBindAddress",): "127.0.0.1", ("streamingConnectionIdleTimeout",): "4h0m0s",
    ("nodeStatusUpdateFrequency",): "10s", ("nodeLeaseDurationSeconds",): 40, ("imageMinimumGCAge",): "2m0s",
    ("volumeStatsAggPeriod",): "1m0s", ("cpuManagerPolicy",): "none", ("cpuManagerReconcilePeriod",): "10s",
    ("memoryManagerPolicy",): "None", ("topologyManagerPolicy",): "none", ("topologyManagerScope",): "container",
    ("runtimeRequestTimeout",): "2m0s", ("hairpinMode",): "promiscuous-bridge", ("maxPods",): 110,
    ("maxOpenFiles",): 1000000, ("contentType",): "application/vnd.kubernetes.protobuf", ("kubeAPIBurst",): 100,
    ("evictionPressureTransitionPeriod",): "5m0s", ("containerLogMaxSize",): "10Mi",
    ("logging", "format"): "text", ("logging", "flushFrequency"): "5s",
    ("configMapAndSecretChangeDetectionStrategy",): "Watch", ("podLogsDir",): "/var/log/pods",
    ("containerRuntimeEndpoint",): "unix:///run/containerd/containerd.sock",
    ("volumePluginDir",): "/usr/libexec/kubernetes/kubelet-plugins/volume/exec/",
}  # fmt: skip
#: The same, with a default that hangs on another setting
_DERIVED = {("nodeStatusReportFrequency",)}
#: The same for a kubelet that is started without --config (applyLegacyDefaults)
_OPEN: dict[Path, Any] = {_AUTH: True, _WEBHOOK: False, _MODE: "AlwaysAllow", _PORT: 10255}
_TLS = ("", "VersionTLS10", "VersionTLS11", "VersionTLS12", "VersionTLS13")


def _tls(v: object) -> int:
    return 3 if v in ("", None) else _TLS.index(v) if v in _TLS else -1  # Go's own default is 1.2


#: Of the settings that are about safety: whether the second value is the weaker one
_WEAKER: dict[Path, Callable[[Any, Any], bool]] = {
    _AUTH: lambda a, b: bool(b) and not a,
    _WEBHOOK: lambda a, b: bool(a) and not b,
    _MODE: lambda a, b: a != b and b == "AlwaysAllow",
    _PORT: lambda a, b: bool(b) and not a,
    _SECCOMP: lambda a, b: bool(a) and not b,
    ("protectKernelDefaults",): lambda a, b: bool(a) and not b,
    ("makeIPTablesUtilChains",): lambda a, b: bool(a) and not b,
    ("rotateCertificates",): lambda a, b: bool(a) and not b,
    ("podPidsLimit",): lambda a, b: isinstance(a, int) and isinstance(b, int) and a > 0 and (b <= 0 or b > a),
    ("tlsMinVersion",): lambda a, b: _tls(b) < _tls(a),
    ("allowedUnsafeSysctls",): lambda a, b: bool(set(map(str, b or [])) - set(map(str, a or []))),
    ("staticPodURL",): lambda a, b: bool(b) and a != b,
    ("address",): lambda a, b: a in ("127.0.0.1", "::1") and b not in ("127.0.0.1", "::1"),
}

#: The settings of KubeletConfiguration v1beta1 at v1.35.0; those with settings of their own that are known here
_NESTED: dict[Path, tuple[str, ...]] = {
    ("authentication",): ("x509", "webhook", "anonymous"),
    ("authentication", "x509"): ("clientCAFile",),
    ("authentication", "webhook"): ("enabled", "cacheTTL"),
    ("authentication", "anonymous"): ("enabled",),
    ("authorization",): ("mode", "webhook"),
    ("authorization", "webhook"): ("cacheAuthorizedTTL", "cacheUnauthorizedTTL"),
    ("memorySwap",): ("swapBehavior",),
    ("crashLoopBackOff",): ("maxContainerRestartPeriod",),
    ("logging",): ("format", "flushFrequency", "verbosity", "vmodule", "options"),
}
_FIELDS = tuple(
    str.split("""
        enableServer staticPodPath podLogsDir syncFrequency fileCheckFrequency httpCheckFrequency staticPodURL
        staticPodURLHeader address port readOnlyPort tlsCertFile tlsPrivateKeyFile tlsCipherSuites tlsMinVersion
        rotateCertificates serverTLSBootstrap authentication authorization registryPullQPS registryBurst
        imagePullCredentialsVerificationPolicy preloadedImagesVerificationAllowlist eventRecordQPS eventBurst
        enableDebuggingHandlers enableContentionProfiling healthzPort healthzBindAddress oomScoreAdj clusterDomain
        clusterDNS streamingConnectionIdleTimeout nodeStatusUpdateFrequency nodeStatusReportFrequency
        nodeLeaseDurationSeconds imageMinimumGCAge imageMaximumGCAge imageGCHighThresholdPercent
        imageGCLowThresholdPercent volumeStatsAggPeriod kubeletCgroups systemCgroups cgroupRoot cgroupsPerQOS
        cgroupDriver cpuManagerPolicy singleProcessOOMKill cpuManagerPolicyOptions cpuManagerReconcilePeriod
        memoryManagerPolicy topologyManagerPolicy topologyManagerScope topologyManagerPolicyOptions qosReserved
        runtimeRequestTimeout hairpinMode maxPods podCIDR podPidsLimit resolvConf runOnce cpuCFSQuota
        cpuCFSQuotaPeriod nodeStatusMaxImages maxOpenFiles contentType kubeAPIQPS kubeAPIBurst serializeImagePulls
        maxParallelImagePulls evictionHard evictionSoft evictionSoftGracePeriod evictionPressureTransitionPeriod
        evictionMaxPodGracePeriod evictionMinimumReclaim mergeDefaultEvictionSettings podsPerCore
        enableControllerAttachDetach protectKernelDefaults makeIPTablesUtilChains iptablesMasqueradeBit
        iptablesDropBit featureGates failSwapOn memorySwap containerLogMaxSize containerLogMaxFiles
        containerLogMaxWorkers containerLogMonitorInterval configMapAndSecretChangeDetectionStrategy systemReserved
        kubeReserved reservedSystemCPUs showHiddenMetricsForVersion systemReservedCgroup kubeReservedCgroup
        enforceNodeAllocatable allowedUnsafeSysctls volumePluginDir providerID kernelMemcgNotification logging
        enableSystemLogHandler enableSystemLogQuery shutdownGracePeriod shutdownGracePeriodCriticalPods
        shutdownGracePeriodByPodPriority crashLoopBackOff reservedMemory enableProfilingHandler
        enableDebugFlagsHandler seccompDefault memoryThrottlingFactor registerWithTaints registerNode tracing
        localStorageCapacityIsolation containerRuntimeEndpoint imageServiceEndpoint failCgroupV1 userNamespaces
        apiVersion kind
        """)
)
#: Settings that the kubelet itself changes after it has read them: from the runtime, or before it shows them
_CHANGED_LATER = {("cgroupDriver",), ("staticPodURLHeader",)}

#: A flag -> (the setting, how its value is written)
_FLAGS: dict[str, tuple[Path, str]] = {
    name: (tuple(path.split(".")), kind)
    for kind, held in {
        "bool": "enable-server=enableServer fail-swap-on=failSwapOn fail-cgroupv1=failCgroupV1 "
        "anonymous-auth=authentication.anonymous.enabled authentication-token-webhook=authentication.webhook.enabled "
        "rotate-server-certificates=serverTLSBootstrap rotate-certificates=rotateCertificates "
        "enable-debugging-handlers=enableDebuggingHandlers contention-profiling=enableContentionProfiling "
        "cgroups-per-qos=cgroupsPerQOS runonce=runOnce cpu-cfs-quota=cpuCFSQuota "
        "enable-controller-attach-detach=enableControllerAttachDetach "
        "make-iptables-util-chains=makeIPTablesUtilChains kernel-memcg-notification=kernelMemcgNotification "
        "local-storage-capacity-isolation=localStorageCapacityIsolation serialize-image-pulls=serializeImagePulls "
        "protect-kernel-defaults=protectKernelDefaults register-node=registerNode",
        "int": "port=port read-only-port=readOnlyPort registry-qps=registryPullQPS registry-burst=registryBurst "
        "event-qps=eventRecordQPS event-burst=eventBurst healthz-port=healthzPort oom-score-adj=oomScoreAdj "
        "image-gc-high-threshold=imageGCHighThresholdPercent image-gc-low-threshold=imageGCLowThresholdPercent "
        "max-pods=maxPods pod-max-pids=podPidsLimit container-log-max-files=containerLogMaxFiles "
        "node-status-max-images=nodeStatusMaxImages max-open-files=maxOpenFiles kube-api-qps=kubeAPIQPS "
        "kube-api-burst=kubeAPIBurst eviction-max-pod-grace-period=evictionMaxPodGracePeriod "
        "v=logging.verbosity "
        "pods-per-core=podsPerCore iptables-masquerade-bit=iptablesMasqueradeBit iptables-drop-bit=iptablesDropBit",
        "text": "logging-format=logging.format log-flush-frequency=logging.flushFrequency "
        "pod-manifest-path=staticPodPath sync-frequency=syncFrequency "
        "file-check-frequency=fileCheckFrequency http-check-frequency=httpCheckFrequency manifest-url=staticPodURL "
        "address=address container-runtime-endpoint=containerRuntimeEndpoint "
        "image-service-endpoint=imageServiceEndpoint "
        "authentication-token-webhook-cache-ttl=authentication.webhook.cacheTTL "
        "client-ca-file=authentication.x509.clientCAFile authorization-mode=authorization.mode "
        "authorization-webhook-cache-authorized-ttl=authorization.webhook.cacheAuthorizedTTL "
        "authorization-webhook-cache-unauthorized-ttl=authorization.webhook.cacheUnauthorizedTTL "
        "tls-cert-file=tlsCertFile tls-private-key-file=tlsPrivateKeyFile tls-min-version=tlsMinVersion "
        "healthz-bind-address=healthzBindAddress cluster-domain=clusterDomain volume-plugin-dir=volumePluginDir "
        "streaming-connection-idle-timeout=streamingConnectionIdleTimeout "
        "node-status-update-frequency=nodeStatusUpdateFrequency minimum-image-ttl-duration=imageMinimumGCAge "
        "volume-stats-agg-period=volumeStatsAggPeriod kubelet-cgroups=kubeletCgroups system-cgroups=systemCgroups "
        "provider-id=providerID cgroup-driver=cgroupDriver cgroup-root=cgroupRoot "
        "cpu-manager-policy=cpuManagerPolicy cpu-manager-reconcile-period=cpuManagerReconcilePeriod "
        "topology-manager-policy=topologyManagerPolicy runtime-request-timeout=runtimeRequestTimeout "
        "hairpin-mode=hairpinMode pod-cidr=podCIDR resolv-conf=resolvConf cpu-cfs-quota-period=cpuCFSQuotaPeriod "
        "container-log-max-size=containerLogMaxSize kube-api-content-type=contentType "
        "eviction-pressure-transition-period=evictionPressureTransitionPeriod reserved-cpus=reservedSystemCPUs "
        "topology-manager-scope=topologyManagerScope system-reserved-cgroup=systemReservedCgroup "
        "kube-reserved-cgroup=kubeReservedCgroup memory-manager-policy=memoryManagerPolicy",
        "list": "tls-cipher-suites=tlsCipherSuites cluster-dns=clusterDNS allowed-unsafe-sysctls=allowedUnsafeSysctls "
        "enforce-node-allocatable=enforceNodeAllocatable",
        "map": "qos-reserved=qosReserved eviction-soft-grace-period=evictionSoftGracePeriod "
        "eviction-minimum-reclaim=evictionMinimumReclaim system-reserved=systemReserved kube-reserved=kubeReserved "
        "topology-manager-policy-options=topologyManagerPolicyOptions",
        "one": "cpu-manager-policy-options=cpuManagerPolicyOptions",
        "less": "eviction-hard=evictionHard eviction-soft=evictionSoft",
        "gates": "feature-gates=featureGates",
        "opaque": "vmodule=logging.vmodule manifest-url-header=staticPodURLHeader reserved-memory=reservedMemory "
        "register-with-taints=registerWithTaints",
    }.items()
    for name, _, path in (pair.partition("=") for pair in held.split())
}
#: Flags that set nothing the files could, and whether each takes a value
_OTHERS = {
    **dict.fromkeys(
        str.split("""
        config config-dir kubeconfig bootstrap-kubeconfig hostname-override node-ip cert-dir cloud-provider
        cloud-config root-dir node-labels lock-file minimum-container-ttl-duration
        maximum-dead-containers-per-container maximum-dead-containers experimental-mounter-path runtime-cgroups
        pod-infra-container-image image-credential-provider-config image-credential-provider-bin-dir
        housekeeping-interval application-metrics-count-limit boot-id-file container-hints containerd
        event-storage-age-limit event-storage-event-limit global-housekeeping-interval machine-id-file
        storage-driver-user storage-driver-password storage-driver-host storage-driver-db storage-driver-table
        storage-driver-buffer-duration containerd-namespace
        container-runtime
        """),
        True,
    ),
    **dict.fromkeys(
        str.split("""
        exit-on-lock-contention experimental-allocatable-ignore-eviction keep-terminated-pod-volumes
        register-schedulable enable-load-reader log-cadvisor-usage storage-driver-secure seccomp-default
        """),
        False,
    ),
}


class NotRead(Exception):
    """A source that cannot be judged, and why."""


@dataclass
class _Value:
    value: Any
    source: str
    known: bool = True


@dataclass
class _State:
    #: setting -> its value and where it comes from
    held: dict[Path, _Value] = field(default_factory=dict)
    #: (setting, the value that does not count, its source, the source that wins)
    lost: list[tuple[Path, Any, str, str]] = field(default_factory=list)
    findings: list[Obj] = field(default_factory=list)
    unsettled: list[Obj] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def find(self, key: str, severity: str, title: str, detail: str, fix: str, source: str = _DOC) -> None:
        held = {"key": key, "severity": severity, "title": title, "detail": detail, "fix": fix, "source": source}
        self.findings.append(held)

    def open(self, key: str, what: str) -> None:
        self.unsettled.append({"key": key, "what": what})

    def either(self, path: Path, value: Any, source: str) -> None:
        """One of two values, and which one is not settled: the weaker is kept, to be judged."""
        was = self.held.get(path)
        keep = was is not None and was.value is not None and _grade(path, was.value, value) != "high"
        self.held[path] = _Value(was.value if was is not None and keep else value, source, False)

    def put(self, path: Path, value: Any, source: str, known: bool = True) -> None:
        was = self.held.get(path)
        if was is not None and was.known and was.source not in _DEFAULTED and not _same(path, was.value, value, True):
            self.lost.append((path, was.value, was.source, source))
        self.held[path] = _Value(value, source, known)


# -- values ------------------------------------------------------------------------------------------------------------

_DURATION = re.compile(r"[+-]?(?:\d{1,15}(?:\.\d{0,15})?(?:ns|us|\u00b5s|\u03bcs|ms|s|m|h)){1,8}\Z", re.ASCII)
_UNITS = {"ns": 1, "us": 10**3, "\u00b5s": 10**3, "\u03bcs": 10**3, "ms": 10**6, "s": 10**9, "m": 60 * 10**9}


def _duration(v: object) -> float | None:
    """Nanoseconds, None for anything Go's ParseDuration does not take."""
    if v == "0":
        return 0
    if not isinstance(v, str) or not _DURATION.match(v):
        return None
    parts = re.findall(r"(\d+(?:\.\d*)?)(ns|us|\u00b5s|\u03bcs|ms|s|m|h)", v)
    return sum(float(n) * _UNITS.get(u, 3600 * 10**9) for n, u in parts) * (-1 if v[0] == "-" else 1)


def _plain(path: Path, v: Any) -> Any:
    """A value in one form: an empty one is the same as none, and a time is the same however it is written."""
    if path == ("podPidsLimit",) and (v is None or (isinstance(v, int) and v <= 0)):
        return -1  # the kubelet sets a limit only above 0
    if isinstance(v, str) and (t := _duration(v)) is not None:
        v = t
    return None if v in (False, 0, "", [], {}) else v


def _same(path: Path, a: Any, b: Any, part: bool = False) -> bool:
    """Whether two values are the same to the kubelet. ``part``: of a mapping, what ``a`` names has to be in ``b``."""
    if part and isinstance(a, dict) and isinstance(b, dict):
        # An empty value under logging is one that was left out.
        held = {k: v for k, v in a.items() if path[0] != "logging" or _plain(path, v) is not None}
        return all(_same((*path, str(k)), v, b.get(k), True) for k, v in held.items())
    a, b = _plain(path, a), _plain(path, b)
    return isinstance(a, bool) == isinstance(b, bool) and bool(a == b)


def _shown(path: Path, v: Any) -> str:
    if path == ("staticPodURLHeader",):
        return "(not shown)"
    if path == ("staticPodURL",) and isinstance(v, str):
        v = re.sub(r"//[^/]*@", "//(not shown)@", v)
    text = "none" if v in (None, "", [], {}) else str(v).lower() if isinstance(v, bool) else str(v)
    return text if len(text) <= 120 else text[:117] + "..."


def _filled(path: Path, v: Any) -> Any:
    """What a value in a file comes to: an empty one is the default, for the settings where the two are the same."""
    return _EMPTY[path] if path in _EMPTY and _plain(path, v) is None else v


def _name(path: Path) -> str:
    return ".".join(path)


# -- the command line --------------------------------------------------------------------------------------------------


def words(text: str) -> list[str]:
    """The arguments of the kubelet as they were saved: ``/proc/PID/cmdline`` as it is, or with its zero bytes turned
    into line ends, or one line as ``ps`` prints it, which puts one space between them and quotes nothing."""
    unclear = "the command line can be read in more than one way: save /proc/PID/cmdline as it is"
    if "\0" in text:
        held = text.split("\0")
        held = held[:-1] if not held[-1] else held
    elif "\n" in text.removesuffix("\n"):
        held = text.removesuffix("\n").split("\n")  # an empty line is an empty argument
        if any("\r" in x or x.endswith("\\") or re.search(r"\s-", x) for x in held):
            raise NotRead(unclear)
    else:
        line = text.removesuffix("\n")
        # Two spaces are an empty argument between them, or one that has a space.
        if re.search(r"[\\'\"]|\s\s|^\s|\s\Z|[^\S ]", line):
            raise NotRead(unclear)
        held = line.split(" ") if line else []
    if not held:
        raise NotRead("the command line is empty")
    if held[0].startswith("-"):
        return held
    first = held.pop(0).rpartition("/")[2]
    if first == "hyperkube" and held and held[0] == "kubelet":
        return held[1:]
    if not re.fullmatch(r"kubelet(?:[-_.]v?[0-9][\w.+-]{0,40})?", first, re.ASCII):
        raise NotRead("the command line does not start with the kubelet's own program")
    return held


_ARGUMENT = 131_072  # MAX_ARG_STRLEN
_INTEGER = re.compile(r"([+-]?)(?:(0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+|[1-9][0-9]*|0)|0([0-7]+))\Z", re.ASCII)


def _integer(text: str, name: str) -> int:
    """As Go's ParseInt with base 0 reads it: a 0 in front is octal."""
    found = _INTEGER.match(text) if len(text) < 80 else None
    value = 0 if found is None else int(found[2], 0) if found[2] else int(found[3], 8)
    if found is None or value >= 2 ** (63 if name in ("pod-max-pids", "max-open-files") else 31):
        raise NotRead(f"--{name} has a value that is no number it takes")
    return -value if found[1] == "-" else value


def _bool(text: str) -> bool:
    if text in ("1", "t", "T", "TRUE", "true", "True"):
        return True
    if text in ("0", "f", "F", "FALSE", "false", "False"):
        return False
    raise NotRead(f"{text!r} is not true or false")


def parse_flags(args: Sequence[str]) -> tuple[dict[str, list[str]], list[str]]:
    """(flag -> its values in order, the flags that are not known here), as pflag reads them."""
    out: dict[str, list[str]] = {}
    odd: list[str] = []
    rest = list(args)
    while rest:
        word = rest.pop(0)
        if word == "--" and not rest:
            break
        if not word.startswith("-") or word in ("-", "--"):
            nth = len(args) - len(rest)
            raise NotRead(f"word {nth} of the command line belongs to no flag, and a kubelet does not start with that")
        if not word.startswith("--"):
            if word[1] != "v" or (word == "-v" and not rest):
                raise NotRead(f"word {len(args) - len(rest)} is a short flag that is not known here, or has no value")
            out.setdefault("v", []).append(rest.pop(0) if word == "-v" else word[2:].removeprefix("="))
            continue
        name, given, value = word[2:].partition("=")
        name = name.replace("_", "-")
        plain = _FLAGS[name][1] == "bool" if name in _FLAGS else _OTHERS.get(name) is False
        if not given and plain:
            value = "true"
        elif not given and name not in _FLAGS and name not in _OTHERS:
            # Whether the next word is its value cannot be told.
            if rest and not rest[0].startswith("-"):
                rest.pop(0)
        elif not given:
            if not rest:
                raise NotRead(f"--{name} has no value")
            value = rest.pop(0)
        if name not in _FLAGS and name not in _OTHERS:
            odd.append(name)
        out.setdefault(name, []).append(value)
    return out, odd


def _flag_value(name: str, given: list[str], file: Any) -> Any:
    kind = _FLAGS[name][1]
    if any(len(v) >= _ARGUMENT for v in given):
        # Said here and not left to csv, whose own limit is one for the whole process and is moved by others.
        raise NotRead(f"--{name} has a value that is longer than Linux lets an argument be")
    try:
        if kind == "bool":
            return _bool(given[-1])
        if kind == "int":
            return _integer(given[-1], name)
        if kind == "text":
            return given[-1]
        if kind == "list":
            return [x for v in given for row in csv.reader([v]) for x in row]
        pairs = given if kind == "one" else [x for v in given for x in v.split(",") if x]
        held = {}
        for pair in pairs:
            key, there, value = pair.partition("<" if kind == "less" else "=")
            if not there:
                raise NotRead(f"--{name} has a part without a value: {pair!r}")
            held[key.strip()] = _bool(value.strip()) if kind == "gates" else value.strip()
        return {**(file if kind == "gates" and isinstance(file, dict) else {}), **held}
    except (ValueError, csv.Error) as exc:
        raise NotRead(f"--{name} has the value {given[-1]!r}, which is not one it takes"[:300]) from exc


# -- the files ---------------------------------------------------------------------------------------------------------


def _merged(o: Any, lines: Any, at: tuple[Any, ...] = ()) -> bool:
    """Whether a mapping holds a key that nobody wrote there: YAML's merge, under whatever name."""
    if isinstance(o, dict):
        return any((*at, str(k)) not in lines or _merged(v, lines, (*at, str(k))) for k, v in o.items())
    return isinstance(o, list) and any(_merged(v, lines, (*at, n)) for n, v in enumerate(o))


def _one(name: str, docs: Sequence[Document]) -> Obj:
    held = [d for d in docs if d.data is not None]
    if len(held) != 1:
        raise NotRead(f"{name} holds {len(held)} documents, not one")
    if held[0].duplicate_keys:
        raise NotRead(f"{name} writes a key twice, and which one counts is not settled")
    if any("<<" in path for path in held[0].lines) or (held[0].lines and _merged(held[0].data, held[0].lines)):
        # The kubelet's YAML reader takes the merged value where the key comes after a setting, and others the setting.
        why = "merges one mapping into another (<<), or has a key that is no text"
        raise NotRead(f"{name} {why}, and what the kubelet makes of that is not settled")
    o = held[0].data
    if not isinstance(o, dict) or o.get("kind") != "KubeletConfiguration":
        raise NotRead(f"{name} is not a KubeletConfiguration")
    if o.get("apiVersion") != "kubelet.config.k8s.io/v1beta1":
        raise NotRead(f"{name} is not kubelet.config.k8s.io/v1beta1, the version this reads")
    return o


def _leaves(o: Obj, at: Path = ()) -> Iterable[tuple[Path, Any]]:
    """Every setting a file names. A mapping whose settings are known here is gone into, any other is one setting."""
    for key, value in o.items():
        path = (*at, str(key))
        if at == () and key in ("apiVersion", "kind"):
            continue
        if path in _NESTED and isinstance(value, dict):
            yield from _leaves(value, path)
        else:
            yield path, value


def _is_setting(path: Path) -> bool:
    return (path[0] in _FIELDS) if len(path) == 1 else path[-1] in _NESTED.get(path[:-1], ())


def _spelled(path: Path) -> Path | None:
    """The setting that a name stands for when capitals do not count, None when it is no setting's name at all."""
    out: Path = ()
    for part in path:
        names = _FIELDS if not out else _NESTED.get(out, ())
        found = next((n for n in names if n.lower() == part.lower()), None)
        if found is None:
            return None
        out = (*out, found)
    return out


def _placed(path: Path, value: Any, folder: str | None) -> Any:
    """A path that the --config file writes from its own directory, as the kubelet makes it whole."""
    if folder and _relative(path, value):
        return posixpath.normpath(f"{folder}/{value}")
    return value


def _relative(path: Path, value: Any) -> bool:
    return path[-1] in _PLACES and isinstance(value, str) and value != "" and not value.startswith("/")


def _base(st: _State, name: str, o: Obj, folder: str | None) -> None:
    """The file of --config. What it writes with other capitals is passed over there (the strict reading fails, and the
    lenient one after it ignores the name)."""
    for path, value in _leaves(o):
        if not _is_setting(path):
            meant = _spelled(path)
            more = f": it is written {_name(meant)}" if meant else ""
            key = f"name:{name}:{_name(path)}@{_digest(value)}"
            st.open(key, f"{name}: {_name(path)} is no setting that is known here{more}")
        elif value is None or (path in _DERIVED and _plain(path, value) is None):
            continue
        elif path in _NESTED:
            raise NotRead(f"{name}: {_name(path)} is not a mapping")
        else:
            whole = _placed(path, _filled(path, value), folder)
            st.put(path, whole, name, not _relative(path, whole))


def _drop_in(st: _State, name: str, o: Obj) -> None:
    for path, value in _leaves(o):
        meant = path if _is_setting(path) else _spelled(path)
        key = f"name:{name}:{_name(path)}@{_digest(value)}"
        if meant is None:
            st.open(key, f"{name}: {_name(path)} is no setting that is known here")
        elif meant != path:
            # The merged files are read by another decoder, for which capitals do not count (encoding/json).
            what = f"{name}: {_name(path)} is written {_name(meant)}, and a drop-in file can count with either"
            before = st.held.get(meant)
            st.open(f"{key}{_digest(before and before.value)}", what)
            st.either(meant, value, name)
        elif value is None:
            what = f"{name} sets {_name(path)} to null: the kubelet takes the default from 1.32 on, and keeps it before"
            was = st.held.get(path)
            st.open(f"null:{name}:{_name(path)}@{_digest(was and was.value)}", what)
            st.held[path] = _Value(was and was.value, name, False)
        elif path in _NESTED:
            raise NotRead(f"{name}: {_name(path)} is not a mapping")
        elif path in _DERIVED and _plain(path, value) is None:
            st.held.pop(path, None)
        else:
            was = st.held.get(path)
            if isinstance(value, dict) and was is not None and isinstance(was.value, dict):
                both = {k: v for k, v in {**was.value, **value}.items() if v is not None}
                st.put(path, both, name)
            else:
                st.put(path, _filled(path, value), name)


# -- what was declared for the node ------------------------------------------------------------------------------------


def _data_url(text: str, packed: bool) -> bytes:
    head, comma, body = text.partition(",")
    if not head.startswith("data:") or not comma:
        raise NotRead(f"the file {_OPENSHIFT} of the MachineConfig is not in it, but at an address")
    try:
        raw = (
            base64.b64decode(unquote_to_bytes(body), validate=True)
            if head.endswith(";base64")
            else unquote_to_bytes(body)
        )
        if packed:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
                raw = f.read(_LARGEST + 1)
    except (binascii.Error, OSError, EOFError, ValueError) as exc:
        raise NotRead(f"the file {_OPENSHIFT} of the MachineConfig cannot be unpacked") from exc
    if len(raw) > _LARGEST:
        raise NotRead(f"the file {_OPENSHIFT} of the MachineConfig is too large")
    return raw


def _at(o: Any, *path: str) -> Any:
    for key in path:
        o = o.get(key) if isinstance(o, dict) else None
    return o


def _declared(name: str, docs: Sequence[Document]) -> tuple[str, Obj]:
    """(what it is called, the KubeletConfiguration) in a MachineConfig, kubeadm's ConfigMap or a file of its own."""
    found: list[tuple[str, str]] = []
    objects: list[Any] = []
    for d in docs:
        if d.duplicate_keys:
            raise NotRead(f"{name} writes a key twice, and which one counts is not settled")
        items = _at(d.data, "items")
        objects += items if isinstance(items, list) else [d.data]
    for o in objects:
        title = f"{_at(o, 'kind')} {_at(o, 'metadata', 'name')}"
        if _at(o, "kind") == "KubeletConfiguration":
            return name, _one(name, docs)
        if _at(o, "kind") == "ConfigMap" and isinstance(text := _at(o, "data", "kubelet"), str):
            found.append((title, text))
        files = _at(o, "spec", "config", "storage", "files") if _at(o, "kind") == "MachineConfig" else None
        for f in files if isinstance(files, list) else []:
            if _at(f, "path") == _OPENSHIFT:
                raw = _data_url(str(_at(f, "contents", "source")), _at(f, "contents", "compression") == "gzip")
                found.append((title, raw.decode("utf-8", "replace")))
    if len(found) != 1:
        raise NotRead(
            f"{name} holds {len(found) or 'no'} kubelet configurations: give the MachineConfig that the node's "
            "annotation machineconfiguration.openshift.io/currentConfig names, kubeadm's ConfigMap kubelet-config, or "
            "a KubeletConfiguration"
        )
    title, text = found[0]
    if len(text) > _LARGEST:
        raise NotRead(f"{title} is too large")
    return title, _one(title, load_documents(text))


# -- the judgement -----------------------------------------------------------------------------------------------------


def _get(o: Obj, path: Path) -> Any:
    return _at(o, *path)


def _set(o: Obj, path: Path, value: Any) -> None:
    for key in path[:-1]:
        o = o.setdefault(key, {})
    o[path[-1]] = value


@dataclass
class Sources:
    """What was given. ``dropins`` holds every file of the directory by its path in it, in the order the kubelet walks
    it, with None for one that is no plain file."""

    cmdline: str | None = None
    config: tuple[str, Sequence[Document]] | None = None
    dropins: Sequence[tuple[str, Sequence[Document] | None]] | None = None
    running: tuple[str, Sequence[Document]] | None = None
    wanted: Sequence[tuple[str, Sequence[Document]]] = ()


def _folder(given: Sources) -> str | None:
    """The directory of the file that --config names, None when it is not known."""
    try:
        flags, _ = parse_flags(words(given.cmdline or ""))
    except NotRead:
        return None
    file = flags.get("config", [""])[-1]
    return posixpath.dirname(file) if file.startswith("/") else None


def _add_up(given: Sources, st: _State, thresholds: bool = False) -> bool:
    """Fill ``st.held`` from the sources, and say whether they were all there and read. ``thresholds``: with the default
    of evictionHard, which the kubelet fills into the file of --config and only there, before it reads a drop-in."""
    whole = True

    def missing(key: str, what: str) -> None:
        nonlocal whole
        whole = False
        st.open(key, what)

    flags: dict[str, list[str]] = {}
    named: dict[str, str | None] = {"config": None, "config-dir": None}  # None: not known
    if given.cmdline is None:
        missing("no-cmdline", "whether a flag changes any of this: give the kubelet's command line with --cmdline")
    else:
        try:
            flags, odd = parse_flags(words(given.cmdline))
            named = {k: flags.get(k, [""])[-1] for k in named}
            for name in sorted(set(odd)):
                missing(f"flag:{name}@{_digest(flags.get(name))}", f"what the flag --{name} does is not known here")
        except NotRead as exc:
            missing(f"flags@{_digest(given.cmdline)}", str(exc))
    file, folder = named["config"], named["config-dir"]
    defaults = {**_DEFAULTS, **(_OPEN if file == "" else {})}
    for path, value in defaults.items():
        st.held[path] = _Value(value, _OPEN_DEFAULT if file == "" and path in _OPEN else _DEFAULT)

    def forget() -> None:
        for v in st.held.values():
            v.known = False

    if file == "":
        if given.config is not None:
            st.find(
                "not-read:config", "medium", f"the kubelet does not read {given.config[0]}",
                "It is started without --config. Every setting that no flag names is then the command line's default.",
                "Start the kubelet with --config and the path of the file.", _FLAG_DOC,
            )  # fmt: skip
    elif given.config is None:
        forget()
        missing("no-config", f"what its file says{f' ({file})' if file else ''}: give a copy with --kubelet-config")
    else:
        try:
            _base(st, given.config[0], _one(*given.config), _folder(given))
            hard, merge = (st.held.get((k,)) for k in ("evictionHard", "mergeDefaultEvictionSettings"))
            if thresholds and hard is None:
                st.held[("evictionHard",)] = _Value(dict(_THRESHOLDS), _DEFAULT)
            elif thresholds and hard and merge and merge.value is True and isinstance(hard.value, dict):
                hard.value = {**_THRESHOLDS, **hard.value}
        except NotRead as exc:
            forget()
            missing(f"config@{_digest([d.data for d in given.config[1]])}", str(exc))
    if folder == "":
        if given.dropins:
            st.find(
                "not-read:config-dir", "medium", f"the kubelet reads none of the {len(given.dropins)} drop-in file(s)",
                "It is started without --config-dir.",
                "Start the kubelet with --config-dir and the path of the directory, or remove the files.", _FLAG_DOC,
            )  # fmt: skip
    elif given.dropins is None:
        if folder:
            forget()
            missing(f"no-drop-ins@{folder}", f"what the drop-in files in {folder} say: give a copy with --drop-ins")
        elif given.cmdline is None and given.config is not None:
            st.notes.append("a drop-in directory would be on the command line, as --config-dir")
    else:
        for name, docs in given.dropins:
            _one_drop_in(st, name, docs, missing, forget)
    file_seccomp = st.held[_SECCOMP]
    for name, values in flags.items():
        if name not in _FLAGS:
            continue
        path, kind = _FLAGS[name]
        was = st.held.get(path)
        try:
            value = None if kind == "opaque" else _flag_value(name, values, was.value if was else None)
        except NotRead as exc:
            missing(f"flag:{name}@{_digest(values)}", str(exc))
            st.held[path] = _Value(was and was.value, f"--{name}", False)
            continue
        whole_map = kind != "gates" or was is None or was.known
        st.put(path, value, f"--{name}", kind != "opaque" and whole_map)
    if "seccomp-default" in flags:
        try:
            on = _bool(flags["seccomp-default"][-1])
        except NotRead as exc:
            missing(f"flag:seccomp-default@{_digest(flags['seccomp-default'])}", str(exc))
        else:
            if on:
                st.held[_SECCOMP] = _Value(True, "--seccomp-default")
            elif file_seccomp.value is True:
                st.notes.append("--seccomp-default=false changes nothing: the file turns it on, and either is enough")
    return whole


def added_up(given: Sources) -> tuple[dict[Path, _Value], bool, list[str]]:
    """(what the sources add up to, whether they were all there and read, what is not settled about them)."""
    st = _State()
    whole = _add_up(given, st, thresholds=True)
    return st.held, whole, [u["what"] for u in st.unsettled]


def _one_drop_in(
    st: _State,
    name: str,
    docs: Sequence[Document] | None,
    missing: Callable[[str, str], None],
    forget: Callable[[], None],
) -> None:
    counts = name.rpartition("/")[2].endswith(".conf")
    try:
        if docs is None:
            raise NotRead(f"{name} is no plain file")
        o = _one(name, docs)
        if counts:
            _drop_in(st, name, o)
    except NotRead as exc:
        if counts:
            forget()
            missing(f"drop-in:{name}@{_digest([d.data for d in docs or ()])}", str(exc))
        return
    if not counts:
        said = [_name(p) for p, _ in _leaves(o)]
        st.find(
            f"not-read:{name}@{_digest(o)}", "medium", f"the kubelet does not read {name}",
            f"Of the drop-in directory it reads only files whose name ends in .conf. This one sets "
            f"{', '.join(said[:8]) or 'nothing'}{f' and {len(said) - 8} more' if len(said) > 8 else ''}.",
            "Give its name that ending, or remove it.",
        )  # fmt: skip


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _judge(st: _State, o: Obj, when: str, said: Callable[[Path], str]) -> None:
    """The same questions as `posture nodes`, asked of the settings as they add up."""
    found, unsettled, notes = nodes.judge_settings(o, True)
    for f in found:
        paths = {
            "kubelet-open": (_MODE, _AUTH), "kubelet-allows-everyone-signed-in": (_MODE,),
            "kubelet-anonymous": (_AUTH,), "kubelet-read-only-port": (_PORT, ("address",)),
        }[f.id]  # fmt: skip
        where = "; ".join(f"{_name(p)} is {_shown(p, _get(o, p))}, {said(p)}" for p in paths)
        values = _digest([_get(o, p) for p in paths])
        if any(x["key"] == f"{f.id}@{values}" for x in st.findings):
            continue
        st.find(f"{f.id}@{values}", f.severity, f.title, f"{f.detail} {when}: {where}.", f.fix, f.source)
    for why in unsettled:
        st.open(f"value:{why.partition(' ')[0]}@{_digest([when, why, o])}", f"{when}: {why}")
    st.notes += [f"{when}: {n}" for n in notes if n not in " ".join(st.notes)]


def _grade(path: Path, wanted: Any, used: Any) -> str:
    weaker = _WEAKER.get(path)
    try:
        if weaker and weaker(wanted, used):
            return "high"
    except TypeError:
        return "high"
    return "medium" if weaker or path[0] in ("authentication", "authorization") else "low"


def report(given: Sources, accepted: Iterable[str] = ()) -> Obj:
    from kube_noob.sanitize import visible

    st = _State()
    sources = given.cmdline is not None or given.config is not None or given.dropins is not None
    whole = _add_up(given, st) if sources else False
    if given.cmdline is not None and "\0" not in given.cmdline:
        st.notes.append(
            "the command line was read as text, which does not show where an argument with a space in it ends: only "
            "/proc/PID/cmdline as it is does"
        )
    running: Obj | None = None
    if given.running is not None:
        try:
            held, live = nodes._settings(given.running[1])
            if not live:
                raise NotRead(f"{given.running[0]} is not the answer of /configz, which starts with kubeletconfig")
            running = held
        except (nodes._Unreadable, NotRead) as exc:
            st.open(f"running@{_digest([d.data for d in given.running[1]])}", str(exc))
    elif sources:
        st.open(
            "running",
            "whether the kubelet that runs uses this: it reads its files only when it starts. Give the saved answer of "
            "/configz with --configz",
        )
    try:
        if running is not None:
            _judge(st, running, "Now", lambda p: "as the running kubelet says")
        if sources:
            _judge_sources(st)
    except nodes._Unreadable as exc:
        st.open("shape", str(exc))
    if running is not None and sources:
        _compare_running(st, running, whole)
    for name, docs in given.wanted:
        try:
            _compare_wanted(st, *_declared(name, docs), running, whole if sources else None, _folder(given))
        except NotRead as exc:
            st.open(f"wanted:{name}@{_digest([d.data for d in docs])}", str(exc))
    for path, value, source, winner in st.lost:
        now = st.held[path]
        if now.known and _grade(path, value, now.value) == "high":
            st.find(
                f"overruled:{_name(path)}@{_digest([value, now.value, source, now.source])}", "medium",
                f"{source} sets {_name(path)} to {_shown(path, value)}, and that does not count",
                f"{winner} comes after it" + (f", and {now.source} last" if winner != now.source else "")
                + f": the kubelet takes {_shown(path, now.value)}, which is weaker.",
                f"Remove {'the flag ' * now.source.startswith('--') or 'it from '}{now.source}, or change it there.",
            )  # fmt: skip
    return _finish(st, running, accepted, visible)


def _judge_sources(st: _State) -> None:
    """What is not settled is judged by what was read of it: an open setting stays a finding until it is closed."""
    o: Obj = {}
    why = _digest(sorted(u["key"] for u in st.unsettled))
    for path in (_AUTH, _MODE, _PORT, _SECCOMP, ("podPidsLimit",), ("address",)):
        v = st.held[path]
        _set(o, path, v.value)
        if not v.known and path in (_AUTH, _MODE, _PORT):
            st.open(f"value:{_name(path)}@{why}", f"what {_name(path)} is after the kubelet's next start")

    def said(path: Path) -> str:
        v = st.held[path]
        return f"by {v.source}" + ("" if v.known else ", unless what was not read changes it")

    _judge(st, o, "After its next start", said)


def _compare_running(st: _State, running: Obj, whole: bool) -> None:
    for path, v in st.held.items():
        now = _get(running, path)
        if path in _CHANGED_LATER or not v.known or v.source == "--seccomp-default" or _same(path, v.value, now, True):
            continue
        what = f"{_name(path)} is {_shown(path, now)} in the running kubelet, and {_shown(path, v.value)} by {v.source}"
        key = f"running:{_name(path)}@{_digest([v.value, now])}"
        if not whole:
            st.open(key, f"{what}: something that was not given sets it, or the kubelet was not started since")
            continue
        st.find(
            key, _grade(path, v.value, now), what,
            "Its files or flags were changed and it was not started again, or these are not the ones it was started "
            "with.",
            "Look into which of the two is meant, and start the kubelet again.",
        )  # fmt: skip


def _compare_wanted(st: _State, name: str, o: Obj, running: Obj | None, whole: bool | None, folder: str | None) -> None:
    for path, declared in _leaves(o):
        if not _is_setting(path):
            key = f"name:{name}:{_name(path)}@{_digest(declared)}"
            st.open(key, f"{name}: {_name(path)} is no setting that is known here")
            continue
        empty = _plain(path, declared) is None
        if declared is None or path in _CHANGED_LATER or (empty and (path in _DERIVED or path[0] == "logging")):
            continue
        value = _placed(path, _filled(path, declared), folder)
        held = st.held.get(path)
        by = f", by {held.source}" if held is not None else ""
        settled = True
        if _relative(path, value):
            used, settled = None, False  # from a directory that is not known
        elif running is not None:
            used = _get(running, path)
            by = by if held is not None and _same(path, held.value, used) else ""
        elif whole or (whole is False and held is not None and held.source.startswith("--")):
            # Without every source only a flag settles a setting.
            used, settled = (held.value, held.known) if held is not None else (None, True)
            by = by or ", as none of its files and flags names it"
        else:
            used, settled = None, False
        if not settled:
            key = f"wanted:{name}:{_name(path)}@{_digest(declared)}"
            st.open(key, f"whether the node uses {_name(path)} as {name} declares it")
            continue
        if not _same(path, value, used, True):
            st.find(
                f"wanted:{_name(path)}@{_digest([name, value, used])}", _grade(path, value, used),
                f"{name} declares {_name(path)} as {_shown(path, value)}, and the node uses {_shown(path, used)}{by}",
                "What was declared for the node is not what its kubelet does.",
                "Bring the node to what is declared for it, or declare what is meant.",
            )  # fmt: skip


def _finish(st: _State, running: Obj | None, accepted: Iterable[str], visible: Callable[[Any], str]) -> Obj:
    asked = {str(a) for a in accepted}
    unsettled = list({u["key"]: u for u in st.unsettled}.values())
    keys = {x["key"] for x in (*st.findings, *unsettled)}
    keys |= {visible(k) for k in keys}
    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(asked - keys)]

    def taken(x: Obj) -> bool:
        return x["key"] in asked or visible(x["key"]) in asked

    counted = [f for f in st.findings if not taken(f)]
    left = [u for u in unsettled if not taken(u)]
    rows = sorted(st.findings, key=lambda f: (taken(f), _ORDER.index(f["severity"]), f["key"]))
    table = [
        {
            "setting": _name(path),
            "value": _shown(path, v.value) if v.known else "not known",
            "from": v.source,
            **({"running": _shown(path, _get(running, path))} if running is not None else {}),
        }
        for path, v in sorted(st.held.items(), key=lambda x: (x[0] not in _WEAKER, x[0]))
    ]
    out = {
        "verdict": "at-risk" if counted else "not-determined" if left or strays else "ok",
        "settings": table,
        "findings": [
            {**{("acceptAs" if k == "key" else k): v for k, v in f.items()}, "accepted": taken(f)} for f in rows
        ],
        "notDetermined": [{"what": u["what"], "acceptAs": u["key"], "accepted": taken(u)} for u in unsettled],
        "notAccepted": strays,
        "overruled": [
            {"setting": _name(p), "value": _shown(p, v), "from": source, "by": winner}
            for p, v, source, winner in st.lost
        ],
        "notes": st.notes,
        "limits": _LIMITS,
    }

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: Obj = clean(out)
    return answer


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    lines = [f"kube-noob posture kubelet: {r['verdict']}"]
    for f in r["findings"]:
        lines += [f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}", f"  {f['detail']}"]
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  looked into and fine? --accept {shlex.quote(f['acceptAs'])}"]
        lines.append(f"  source: {f['source']}")
    for u in r["notDetermined"]:
        lines.append(f"not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
        if not u["accepted"]:
            lines.append(f"  looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    lines.append("what it adds up to:")
    for x in r["settings"]:
        now = f"; running: {x['running']}" if "running" in x else ""
        lines.append(f"  {x['setting']}: {x['value']} ({x['from']}{now})")
    for x in r["overruled"]:
        lines.append(f"  does not count: {x['setting']}: {x['value']} from {x['from']}, as {x['by']} comes after it")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
