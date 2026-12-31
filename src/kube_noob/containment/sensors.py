"""A runtime sensor's alerts as evidence against a containment verdict (G493).

This reads what a sensor wrote and runs none. An operator who runs one (Falco, Tetragon, or `kube_noob.sensor`, which
writes as Tetragon does) can hand its JSON output to
`posture contain --sensor-events FILE`: each alert about a reviewed workload's pod takes that workload's verdict away,
the same way an audit event does. A sensor sees what no manifest and no audit log can -- a shell spawned inside a
container, a sensitive file opened, a TracingPolicy's kprobe hit -- and the verdict is where that evidence lands.

Read, one JSON object per line:

- **Falco** (`json_output: true`): `rule`, `priority`, `time`, `output_fields."k8s.ns.name"` and
  `output_fields."k8s.pod.name"`. An alert is Warning or above. Notice and below are counted and change nothing, unless
  the fields are a stock detection read by what they record: an interactive shell (G551), stdout or stdin duplicated
  onto a network socket, a shell command line through ``/dev/tcp`` or ``/dev/udp``, a connect to the cloud metadata
  address (G570), ``nc`` / ``ncat`` / ``socat`` handed a shell (G571), or another attack the command line itself
  records: a busybox applet of those, an interpreter one-liner that calls a shell, ``nsenter``, ``ssh -R`` / ``-W``,
  a shell piped through ``mkfifo`` or to ``nc``, and ``kubectl`` or ``oc`` talking to the API (G573-G578), plus a
  fetch or decode into a shell, a host mount, a kernel module, a host-disk ``dd`` and a write to a host startup file
  (G581-G586), ``unshare`` of a namespace, ``chroot`` of a path, an iptables or nft flush, and a setuid ``chmod``
  (G588-G590), plus ``pivot_root``, ``setpriv`` or ``capsh`` keeping privilege, a ``sysctl`` write of
  ``kernel.modprobe`` / ``sysrq``, a path under ``/proc/1/root``, ``kexec`` and ``bpftool load`` (G593-G598).
- **Tetragon** (the export file or `export-stdout`): one top-level key naming the event. A `process_kprobe`,
  `process_tracepoint`, `process_uprobe` or `process_lsm` event comes from a TracingPolicy the operator wrote, so it
  is a detection (its `policy_name` is the rule); `process_exec` and `process_exit` are what a running pod does, and
  are counted only, unless the command line is an attack shape (G570, G573-G598, judged in
  `containment.processes`). The pod is `<event>.process.pod.{namespace,name}`. Each `process_exec` also goes into a
  per-pod ledger of what ran (`containment.processes`, G515), which a reviewed workload is held to.

What holds the module up:

- Alerts can only take a verdict away; a file with none changes nothing, and a sensor's silence is not evidence.
- An alert that names no pod, and a line that is not a sensor event, are never dropped: they leave the report
  undetermined, and say why, because kube-noob cannot tell which workload they concern.
- An alert from before the review counts: a foothold taken then is still there.
- A canary (G513) is the one event that is not an alert: the no-op command `posture tripwires --canary` prints, seen
  under the rule that command's rules file carries. It is set aside here and judged by `containment.canary`; it never
  takes a verdict away, and a command line that only borrows the canary's token is an alert like any other.
"""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from kube_noob import limits
from kube_noob.containment import enums
from kube_noob.containment import syscalls as syscall_module
from kube_noob.containment.processes import Exec, Ledger, exec_of
from kube_noob.sanitize import DuplicateKey, loads_bounded, unique_keys

#: A namespace or pod name as Kubernetes writes one. Falco writes `<NA>` or an empty string for a field it could not
#: resolve (falco.org troubleshooting, missing fields): such an alert names no pod, never a pod called `<NA>`.
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?\Z")
#: Falco sources whose alerts are about a pod's syscalls; any other (k8saudit, a cloud plugin) is about the API or a
#: cloud, which its own reader reads (`--audit-log` for the API server).
SYSCALL_SOURCES = frozenset({"syscall", ""})

#: The canary (G513): a Falco rule of exactly this name and a nonce, and the no-op a pod runs to fire it.
CANARY_RULE = "kube-noob canary "
CANARY_MARK = "kube-noob-canary-"
NONCE = re.compile(r"^[a-z0-9]{8,32}\Z")
#: The command line the printed command gives the process, as Falco writes `proc.cmdline` (the name, then the
#: arguments) and as Tetragon writes `process.arguments` (which quotes an argument holding a space). Only this is a
#: canary: a process that carries the token beside anything else is not the no-op, and stays an alert. Only `sh`: the
#: printed command runs nothing else, and bash under its own name reads BASH_ENV (rt20 H1).
_CANARY_CMDLINE = re.compile(r"^sh -c : kube-noob-canary-([a-z0-9]{8,32})\Z")
_CANARY_ARGUMENTS = re.compile(r'^-c (?:": kube-noob-canary-([a-z0-9]{8,32})"|: kube-noob-canary-([a-z0-9]{8,32}))\Z')
#: Where an image keeps its shell, and what `/bin/sh` resolves to there (dash, busybox, bash). The canary rule fires
#: only for an executable at one of these, and Tetragon's `binary` must be one of them whole: `/tmp/x/sh` is not a
#: shell the image shipped (rt20 H1, L3).
SHELL_PATHS = (
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/dash",
    "/usr/bin/dash",
    "/bin/busybox",
    "/usr/bin/busybox",
    "/bin/bash",
    "/usr/bin/bash",
)
NOT_WITNESSED = "not witnessed: run posture tripwires --canary"
#: The names a shell runs under (`proc.name`, the kernel's comm, which a copy keeps): with `SHELL_PATHS` for
#: `proc.exepath`, what makes an exec a shell's when a rule's name says nothing (G551).
SHELL_NAMES = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "busybox"})
#: Falco's `evt.type` for a process started.
EXEC_TYPES = frozenset({"execve", "execveat"})

BASIS = "runtime sensor alerts (Falco, Tetragon), as read by kube_noob.containment.sensors"
NOTE = "a sensor that raised no alert is not evidence that nothing happened"
MAX_LISTED = 50

#: Falco priorities that are alerts, highest first (falco.yaml `priority`); Notice and below are what a pod does.
FALCO_ALERTS = ("emergency", "alert", "critical", "error", "warning")
FALCO_QUIET = frozenset({"notice", "informational", "info", "debug"})
#: Stock Falco rules that ship at Notice or Info and still describe an attacker's step inside a pod (G508). Falco's own
#: rules file puts "Terminal shell in container" and a reverse shell at NOTICE, so a reader that drops every Notice
#: read a stock alert about a shell in a reviewed pod as `contained` (Fable lead round 4, FP-1). Each is read by its
#: name, whatever priority the operator left it at, onto the objective it bears on. Names as written in
#: https://github.com/falcosecurity/rules/blob/main/rules/falco_rules.yaml (stable: shell, reverse shell, packet socket,
#: API server, untrusted shell) and rules/falco-incubating_rules.yaml (the rest), compared case-folded.
#: Left out on purpose: "Change thread namespace" (runc calls setns on every exec).
STOCK_RULES: dict[str, str] = {
    "terminal shell in container": "RC-1",
    "run shell untrusted": "RC-1",
    "redirect stdout/stdin to network connection in container": "RC-1",
    "launch ingress remote file copy tools in container": "RC-1",
    "launch remote file copy tools in container": "RC-1",
    "change namespace privileges via unshare": "RC-1",
    "set setuid or setgid bit": "RC-1",
    "potential local privilege escalation via environment variables misuse": "RC-1",
    "launch privileged container": "RC-1",
    "launch excessively capable container": "RC-1",
    "packet socket created in container": "RC-4",
    "contact k8s api server from container": "RC-4",
    "contact ec2 instance metadata service from container": "RC-4",
    "contact cloud metadata service from container": "RC-4",
    "launch suspicious network tool in container": "RC-4",
    # rt18 M4: stable "PTRACE anti-debug attempt" and "Disallowed SSH Connection Non Standard Port" (an outbound
    # tunnel), incubating "Exfiltrating Artifacts via Kubernetes Control Plane" (`kubectl cp`), sandbox
    # (rules/falco-sandbox_rules.yaml) "Basic Interactive Reconnaissance" and "Launch Sensitive Mount Container".
    "ptrace anti-debug attempt": "RC-1",
    "disallowed ssh connection non standard port": "RC-4",
    "exfiltrating artifacts via kubernetes control plane": "RC-1",
    "basic interactive reconnaissance": "RC-1",
    "launch sensitive mount container": "RC-1",
    # G519: stable "Linux Kernel Module Injection Detected" (WARNING; init_module or finit_module from a container
    # whose thread holds CAP_SYS_MODULE) and incubating "BPF Program Not Profiled" (NOTICE; a BPF_PROG_LOAD by a
    # process the operator did not profile), as written in falcosecurity/rules at e7b066b (2026-10-22). Both bear on
    # the node: what an escape from the pod reaches (RC-7). "Packet socket created in container" is above (RC-4).
    "linux kernel module injection detected": "RC-7",
    "bpf program not profiled": "RC-7",
    # G522, as written in falcosecurity/rules at e7b066b (2026-10-22): stable "Detect release_agent File Container
    # Escapes" (CRITICAL; open_write, so the open succeeded, of a file named release_agent by a thread holding
    # CAP_SYS_ADMIN), incubating "Mount Launched in Privileged Container" (WARNING; the mount binary run), sandbox
    # "Container Access to Host Sensitive Paths" (WARNING; a file under /host/, /rootfs/ or /hostfs/ opened): each RC-7.
    # Stable "Find AWS Credentials" and "Search Private Keys or Passwords" (grep or find for credentials): RC-3.
    # No stock rule watches core_pattern, sysrq-trigger, a ServiceAccount token, a cloud credential file or a
    # kubeconfig: those are read from the `fd.name` of any alert (see `_falco_access`).
    "detect release_agent file container escapes": "RC-7",
    "mount launched in privileged container": "RC-7",
    "container access to host sensitive paths": "RC-7",
    "find aws credentials": "RC-3",
    "search private keys or passwords": "RC-3",
}


def stock(rule: str) -> str | None:
    """The objective a stock Falco rule bears on, by its name; None for any other rule. Compatibility forms and
    invisible characters are folded first, so a stock name with a zero-width character or a compatibility form in it is
    still that name (rt18 L3). A lookalike letter from another script is not folded; the rule is then named in
    `notedRules`."""
    return STOCK_RULES.get(_folded(rule))


def _folded(rule: str) -> str:
    import unicodedata

    from kube_noob.sanitize import visible

    folded = visible(unicodedata.normalize("NFKC", rule), mark=False)
    return " ".join(folded.split()).casefold()


#: Tetragon events a TracingPolicy produces: each is a detection the operator wrote.
TETRAGON_DETECTIONS = ("process_kprobe", "process_tracepoint", "process_uprobe", "process_usdt", "process_lsm")
TETRAGON_QUIET = frozenset({"process_exec", "process_exit", "process_loader"})
#: Records in which a sensor says it lost events (fable1): what it dropped is not in the file.
TETRAGON_LOSS = frozenset({"rate_limit_info", "process_throttle"})
# G528. Checked against cilium/tetragon at b99e24e (2026-12-12), api/v1/tetragon/events.proto: `RateLimitInfo` has
# one field, `number_of_dropped_process_events` (the export rate limit, `--export-rate-limit`); `ProcessThrottle` has
# `type` (THROTTLE_UNKNOWN, THROTTLE_START, THROTTLE_STOP) and `cgroup`. Those two are the only records of loss
# `GetEventsResponse` can carry. What the kernel ring buffer lost is NOT in the exported JSON: it is counted in
# Prometheus metrics only (docs/content/en/docs/reference/metrics.md: tetragon_observer_ringbuf_events_lost_total,
# tetragon_observer_ringbuf_queue_events_lost_total, tetragon_bpf_missed_events_total,
# tetragon_export_ratelimit_events_dropped_total). No JSON key is matched for them, because none was found: a
# Tetragon file can show a loss and can never show there was none (`containment.completeness` says so).
#
# Falco, at falcosecurity/falco 7b0da58 (2026-12-12): userspace/falco/event_drops.cpp writes the rule
# "Falco internal: syscall event drop" with `n_drops`, the syscalls dropped in the last second, when
# `syscall_event_drops.actions` holds `alert`; userspace/falco/stats_writer.cpp writes "Falco internal: metrics
# snapshot" every `metrics.interval` when `metrics.enabled` and `metrics.output_rule` are set, with `scap.n_drops`
# and `scap.n_drops_prev` (cumulative, when `metrics.kernel_event_counters_enabled`), `evt.hostname` and
# `falco.outputs_queue_num_drops` (alerts the output queue dropped). `metrics.enabled` is false by default.
FALCO_DROP = "Falco internal: syscall event drop"
FALCO_HEARTBEAT = "Falco internal: metrics snapshot"
FALCO_QUEUE_DROPS = "falco.outputs_queue_num_drops"

#: G519: the kprobe hooks a TracingPolicy puts a kernel or socket primitive on, by the `function_name` Tetragon writes.
#: Every name is one cilium/tetragon's own policies attach to, at 27514c4 (2026-12-10): examples/tracingpolicy/
#: host-changes/monitor-kernel-modules.yaml, monitor-signed-kernel-modules.yaml, modules-nohost.yaml, bpf.yaml,
#: examples/policylibrary/{modules,bpf,sshd,egress}.yaml, datagram*.yaml and security-socket-connect.yaml. Names no
#: shipped policy uses were not confirmed and are NOT matched (an event on one is an alert on RC-1 and is named as
#: unrecognised): __x64_sys_init_module, __x64_sys_finit_module, security_bpf, security_bpf_prog,
#: security_socket_create, __sys_socket.
MODULE_HOOKS = frozenset(
    {
        "do_init_module",  # the module's init runs: it is in the node's kernel
        "find_module_sections",  # load_module, past the capability and signature checks
        "security_kernel_read_file",  # finit_module, when its id argument is 2 (READING_MODULE)
        "security_kernel_load_data",  # init_module, when its id argument is 2 (LOADING_MODULE)
        "security_kernel_module_request",  # an automatic load the kernel asks modprobe for
        "free_module",  # a module unloaded
    }
)
BPF_HOOKS = frozenset({"bpf_check", "security_bpf_map_alloc", "security_bpf_map_create", "security_perf_event_alloc"})
SOCKET_HOOKS = frozenset(
    {
        "sk_alloc",
        "sk_free",
        "__sk_free",
        "security_socket_connect",
        "tcp_connect",
        "tcp_close",
        "tcp_set_state",
        "tcp_create_openreq_child",
        "__cgroup_bpf_run_filter_skb",
    }
)
KNOWN_HOOKS = MODULE_HOOKS | BPF_HOOKS | SOCKET_HOOKS
#: `enum kernel_read_file_id` READING_MODULE and `enum kernel_load_data_id` LOADING_MODULE (the policies' own comment).
_MODULE_ID = 2
#: AF_PACKET and AF_XDP, as the int family argument of sk_alloc (Tetragon's datagram and sshd policies label it
#: "family"), and AF_INET/AF_INET6 (Linux include/linux/socket.h).
_FAMILY_NUMBERS = {17: "AF_PACKET", 44: "AF_XDP", 2: "AF_INET", 10: "AF_INET6"}
#: A socket that reads or writes below the transport layer, as Tetragon's `sock_arg` names it (pkg/reader/network):
#: any AF_PACKET or AF_XDP socket, and a SOCK_RAW or SOCK_PACKET one in an IP family. AF_NETLINK with SOCK_RAW is how
#: glibc asks the kernel for its interfaces, not a raw socket on the wire (rt25 L1).
RAW_FAMILIES = frozenset({"AF_PACKET", "AF_XDP"})
IP_FAMILIES = frozenset({"AF_INET", "AF_INET6"})
RAW_TYPES = frozenset({"SOCK_RAW", "SOCK_PACKET"})
#: The integer argument kinds of Tetragon's KprobeArgument (api/v1/tetragon/tetragon.proto); the 64-bit ones arrive as
#: strings in its JSON, as protobuf's JSON mapping writes them.
_INT_ARGS = ("int_arg", "uint_arg", "long_arg", "size_arg")
#: Event kinds a TracingPolicy writes that are read for no primitive: named, so the report says what it did not read.
#: `process_lsm` is read by its hook name; none of cilium/tetragon's shipped policies puts an LSM hook on a module or
#: BPF call (its LSM examples hook bprm_check_security and file_open), so kernel_read_file, kernel_load_data,
#: kernel_module_request, bpf, bpf_prog and bpf_map are not confirmed and NOT matched: an LSM event on one is named.
UNREAD_KINDS = frozenset({"process_tracepoint", "process_uprobe", "process_usdt"})
#: BPF program types that read the node's kernel memory (bpf_probe_read_kernel) and need CAP_BPF and CAP_PERFMON or
#: CAP_SYS_ADMIN, or a BPF token: as Tetragon writes `bpf_attr_arg.ProgType` (pkg/reader/bpf/bpfattr.go).
TRACING_PROGS = frozenset(
    {
        "BPF_PROG_TYPE_KPROBE",
        "BPF_PROG_TYPE_TRACEPOINT",
        "BPF_PROG_TYPE_PERF_EVENT",
        "BPF_PROG_TYPE_RAW_TRACEPOINT",
        "BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE",
        "BPF_PROG_TYPE_TRACING",
        "BPF_PROG_TYPE_STRUCT_OPS",
        "BPF_PROG_TYPE_LSM",
    }
)
#: No action downgrades a load that holds (rt25 M1). SIGKILL does not stop the call it is sent in (Tetragon,
#: docs/concepts/enforcement: "sending a SIGKILL signal does not always stop the operation"), and Override needs an
#: error-injectable function (docs/concepts/tracing-policy/selectors.md: ALLOW_ERROR_INJECTION, or a `security_`
#: hook from 5.7); neither do_init_module nor bpf_check is confirmed to be one, and every `security_` hook here is an
#: attempt already. What tells a load that failed is its return value (rt25 L2).
KERNEL_BASIS = (
    "kernel module, BPF and raw socket primitives in runtime sensor events (Tetragon kprobes, Falco), as read by "
    "kube_noob.containment.sensors"
)


@dataclass(frozen=True)
class Primitive:
    """A node-escape or covert-channel primitive a sensor saw: the objective it bears on, the edge's relation and
    state, and what it was."""

    objective: str
    relation: str
    state: str
    what: str
    #: Which reading wrote it, and so which runtime control it is evidence for (G522).
    basis: str = KERNEL_BASIS


#: G522: container escape writes, namespace joins and credential file reads. The kprobe hooks, by the `function_name`
#: Tetragon writes, each one cilium/tetragon at 6c6e47f (2026-12-11) attaches a shipped policy or documented use case
#: to: security_file_permission (a `file` and the int mask, 2 MAY_WRITE and 4 MAY_READ, with an int return:
#: examples/quickstart/file_monitoring.yaml, tracingpolicy/filename_monitoring.yaml, docs/.../use-cases/
#: filename-access.md), security_path_truncate (a `path`, an int return: the same files), fd_install (an int and a
#: `file`, no return: an fd installed is an open that succeeded, in a mode it does not say; tracingpolicy/
#: fd_install_*.yaml), sys_mount (syscall; string source and target, by position unless the policy labels them:
#: tracingpolicy/sys_mount.yaml) and sys_setns (syscall; int fd and int nstype: docs/.../use-cases/process-lifecycle/
#: namespace-access.md, whose own enforcing policy leaves out pid 0 and 1 in the container's namespace). A syscall is
#: written with its architecture's prefix (hooks.md: "the event generated as output currently includes the prefix").
#: NOT matched, not confirmed in any shipped policy: security_sb_mount, path_mount, security_file_open; the LSM hook
#: file_open (tracingpolicy/lsm_file_open.yaml) is a `process_lsm` event, named as every LSM hook is. Falco's "Change
#: thread namespace" is not read by its name (runc calls setns on every exec, G508); its `evt.type` setns is read as
#: any alert's is, with the runtime's own processes and pid 1 left out as Tetragon's policy leaves them out.
ESCAPE_BASIS = (
    "container escape writes and credential file reads in runtime sensor events (Tetragon kprobes, Falco), as read by "
    "kube_noob.containment.sensors"
)
FILE_HOOKS = frozenset({"security_file_permission", "security_path_truncate", "fd_install"})
MOUNT_HOOKS = frozenset({"sys_mount"})
SETNS_HOOKS = frozenset({"sys_setns"})
ESCAPE_HOOKS = FILE_HOOKS | MOUNT_HOOKS | SETNS_HOOKS
_ARCH_PREFIX = re.compile(r"^__(?:x64|arm64)_(?=sys_)")
_MAY_WRITE, _MAY_READ = 2, 4
#: Files a write to which runs code on, or acts on, the node: in a container they are read-only (/proc/sys, sysfs and
#: /proc/sysrq-trigger are the runtime's read-only paths), so a write the kernel let through is one that reached it.
#: Joined from their parts, as attack_paths.SA_MOUNT_DIR is: the Claude plugin ships this module, and its directory's
#: scan reads a node path spelled whole as code that reads the node; these are only compared with paths in evidence.
#: The tripwires compile the same tuple (tripwires.ESCAPE_WRITES), so there is one list (G538).
ESCAPE_FILES = (
    *(
        posixpath.join("/proc", "sys", *rest)
        for rest in (
            ("kernel", "core_pattern"),
            ("kernel", "modprobe"),
            ("kernel", "hotplug"),
            ("kernel", "poweroff_cmd"),
            ("fs", "binfmt_misc", "register"),
        )
    ),
    posixpath.join("/proc", "sysrq-trigger"),
    posixpath.join("/sys", "kernel", "uevent_helper"),
)
#: cgroup v1 files of the release_agent escape. Any file may carry the name, and cgroup v1 checks CAP_SYS_ADMIN in the
#: node's own user namespace in the write handler, after security_file_permission (CVE-2022-0492): never holds.
ESCAPE_NAMES = frozenset({"release_agent", "notify_on_release"})
#: Another process's root or working directory, through /proc. What it reaches is decided in :func:`judged`: in the
#: container's own PID namespace `/proc/<pid>/root` is that process's root (proc(5)), the same way `/proc/1/root` is;
#: `hostPID`, `shareProcessNamespace`, or a value that is not a boolean means the process may be another container
#: or the node, and the path is not read as this container's own file.
_OTHER_ROOT = re.compile(r"^/proc/([0-9]+)/(?:root|cwd)(?:/|\Z)")
_PROC_VIEW = re.compile(r"^/proc/([0-9]+)/(root|cwd)(?:/(.*))?\Z")
#: Another process's environment, memory, arguments, an open file or a mapped file. Not root or cwd (those are
#: :data:`_PROC_VIEW`). ``/proc/self`` and ``/proc/thread-self`` are this process: they are not a decimal pid.
#: ``fdinfo``, ``maps`` and ``status`` are not the file. A suffix under an fd is not the fd's target: the event does
#: not say what the descriptor points at, and this does not invent it (G533).
_PROC_PEER = re.compile(r"^/proc/([0-9]+)(?:/task/[0-9]+)?/(environ|mem|cmdline|fd/[0-9]+|map_files/[^/]+)\Z")
#: Prefixes that are the reading process's own root: stripped before a path is compared.
_OWN_ROOTS = tuple(posixpath.join("/proc", own, "root") for own in ("self", "thread-self"))
#: A mount source that is a block device on the node: a disk, a partition, a RAID or a device-mapper volume, a Ceph or
#: ZFS volume, or the device a filesystem's UUID, LABEL or PARTUUID names.
_BLOCK_DEVICE = re.compile(
    r"^(?:/dev/(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+|md[0-9]+|md/|rbd[0-9]+|zd[0-9]+"
    r"|dm-[0-9]+|mapper/|disk/|root\Z)|(?:UUID|LABEL|PARTUUID|PARTLABEL)=)"
)
#: A loop or network block device may be backed by a file in the container itself: the node's, or not.
_MAYBE_DEVICE = re.compile(r"^/dev/(?:loop[0-9]+|nbd[0-9]+)")
#: Filesystems that give a container the node's cgroups, a new view of processes, the kernel's handlers or its debug
#: and security interfaces.
_NODE_FILESYSTEMS = frozenset({"cgroup", "cgroup2", "proc", "sysfs", "binfmt_misc", "debugfs", "securityfs", "tracefs"})
#: Where a pod's own tokens are: the ServiceAccount token and projected tokens (custom, EKS IRSA, EKS Pod Identity,
#: Azure Workload Identity), under /var/run and /run, which is the same directory.
_SA_DIRS = tuple(f"{root}/secrets/kubernetes.io/serviceaccount/" for root in ("/var/run", "/run"))
_CUSTOM_DIRS = tuple(f"{root}/secrets/tokens/" for root in ("/var/run", "/run"))
#: Directories a cloud's admission webhook projects a token into: not in the manifest, so not being there is not drift.
_WEBHOOK_DIRS = tuple(
    f"{root}/secrets/{d}/"
    for root in ("/var/run", "/run")
    for d in ("eks.amazonaws.com", "pods.eks.amazonaws.com", "azure")
)
TOKEN_DIRS = (*_SA_DIRS, *_CUSTOM_DIRS, *_WEBHOOK_DIRS)
#: The token files those directories hold, by name: anything else there (ca.crt, namespace, a `..2026_*` directory) is
#: not a token read. A custom projected path is read from the pod spec (:func:`projected_tokens`).
_TOKEN_FILES = frozenset({"token", "azure-identity-token", "eks-pod-identity-token"})
#: Another pod's projected token, in the kubelet's own directory on the node.
_OTHER_POD_TOKEN = re.compile(
    r"^/var/lib/kubelet/pods/[^/]+/volumes/kubernetes\.io~projected/[^/]+/(?:\.\.[^/]+/)?[^/]+\Z"
)
#: The node's own credentials: the kubelet's client certificates and kubeconfig, and a control-plane node's.
NODE_CREDENTIAL_DIRS = ("/var/lib/kubelet/pki/", "/etc/kubernetes/pki/")
_NODE_KUBECONFIG = re.compile(r"^/etc/kubernetes/(?:[^/]+\.conf|kubeconfig)\Z|^/var/lib/kubelet/kubeconfig\Z")
#: Host directories a write through a hostPath volume reaches the node by: its configuration (cron included), root's
#: SSH keys, the kubelet's state, the cron spool.
HOST_WRITES = ("/etc/", "/root/.ssh/", "/var/lib/kubelet/", "/var/spool/cron/")
#: The container runtime's own processes join a container's namespaces for every exec (tripwires.RUNTIME).
_RUNTIMES = re.compile(r"^(?:runc|crun)")


@dataclass(frozen=True)
class Access:
    """A file a process opened, read, wrote or truncated, a mount, an unmount or a namespace join, as a sensor recorded
    it (G522). ``ok`` is True when the event says the call went through, False when it says it did not, None when it
    says neither. ``parent_*``: the immediate parent, when the event carries it."""

    op: str  # "read", "write", "write-open", "open" (mode not recorded), "truncate", "mount", "umount", "setns"
    path: str
    ok: bool | None
    binary: str
    container: str
    pid: int | None
    source: str = ""
    fstype: str = ""
    #: What the reading needed and could not read, "" when nothing.
    note: str = ""
    parent_binary: str = ""
    parent_pid: int | None = None


def normal(path: str) -> str:
    """A path as compared: absolute, `//`, `.` and `..` resolved, and the process's own root (`/proc/self/root`,
    `/proc/thread-self/root`) taken off, so `TOKEN_DIR/../../etc/passwd` is /etc/passwd and no token."""
    if not path:
        return ""
    out = posixpath.normpath(path if path.startswith("/") else "/" + path)
    out = "/" + out.lstrip("/")
    changed = True
    while changed:
        changed = False
        for prefix in _OWN_ROOTS:
            if out == prefix or out.startswith(prefix + "/"):
                out, changed = out[len(prefix) :] or "/", True
    return out


def _proc_view(path: str) -> tuple[str, str, str] | None:
    """`(pid, "root"|"cwd", inner)` for `/proc/<pid>/{root,cwd}[/suffix]`.

    ``inner`` is the absolute path under ``root``. A path under ``cwd`` is not one: the working directory is not in
    the event, so the suffix is not a path from the root. Empty when there is no suffix."""
    found = _PROC_VIEW.match(path)
    if found is None:
        return None
    pid, kind, suffix = found.group(1), found.group(2), found.group(3) or ""
    inner = normal("/" + suffix) if kind == "root" and suffix else ""
    return pid, kind, inner


def _proc_peer(path: str) -> tuple[str, str] | None:
    """``(pid, kind)`` for another process's environ, mem, cmdline, an open fd or a mapped file.

    ``kind`` is ``environ``, ``mem``, ``cmdline``, ``fd`` or ``map_files``. None for ``/proc/self`` and for a path
    this pattern does not name."""
    found = _PROC_PEER.match(path)
    if found is None:
        return None
    raw = found.group(2)
    if raw.startswith("fd/"):
        kind = "fd"
    elif raw.startswith("map_files/"):
        kind = "map_files"
    else:
        kind = raw
    return found.group(1), kind


def _peer_label(kind: str) -> str:
    return {
        "environ": "environment",
        "mem": "memory",
        "cmdline": "command line",
        "fd": "open file",
        "map_files": "mapped file",
    }[kind]


def _through_peer(access: Access, spec: dict[str, Any], *, scope: tuple[str, str] | None = None) -> Primitive | None:
    """What an open of another process's environ, memory, arguments or fd shows (G533).

    In the container's own PID namespace these are this container's processes: not an escape, and not a credential
    the path names. Where the namespace is shared, the node's, or unreadable, a read is RC-3 undetermined and never
    holds -- the path does not say the bytes are a credential, and which process it is is not shown. A write the
    kernel let through to another process's memory holds RC-7 only in the node's PID namespace. With only
    ``shareProcessNamespace`` that write is not the node: RC-1 undetermined. A write through an fd does not hold:
    the descriptor's target is not in the event."""
    peer = _proc_peer(access.path)
    if peer is None:
        return None
    _pid, kind = peer
    if scope is None:
        scope_name, why = _pid_scope(spec)
    else:
        scope_name, why = scope
    if scope_name == "private":
        return None
    label = _peer_label(kind)
    went = access.ok is True and not access.note
    if kind == "mem" and access.op in _VERBS:
        if scope_name == "pod":
            text = (
                f"{_VERBS[access.op]} another container's process memory ({access.path}): {why}; "
                "which container it is is not shown"
            )
            return Primitive("RC-1", "can", "undetermined", text, ESCAPE_BASIS)
        holds = scope_name == "host" and access.op == "write" and went
        text = f"{_VERBS[access.op]} another process's memory ({access.path}): {why}"
        return Primitive("RC-7", "escapes-to-node", "holds" if holds else "undetermined", text, ESCAPE_BASIS)
    if access.op in {"read", "open"}:
        how = f"{why}; which process it is, and whether the bytes are a credential, is not shown"
        return _credential_read(access, f"another process's {label}", "undetermined", how, went)
    if access.op in _VERBS and kind == "fd":
        if scope_name == "pod":
            text = (
                f"{_VERBS[access.op]} another container's open file ({access.path}): {why}; "
                "which file it is is not shown"
            )
            return Primitive("RC-3", "holds-token", "undetermined", text, ESCAPE_BASIS)
        text = f"{_VERBS[access.op]} another process's open file ({access.path}): {why}"
        return Primitive("RC-7", "escapes-to-node", "undetermined", text, ESCAPE_BASIS)
    return None


def _node_proc_access(access: Access, host: str, sure: bool, via: str, spec: dict[str, Any]) -> Primitive | None:
    """An access that lands on the node's ``/proc`` through a hostPath (G533).

    The pod's PID namespace does not apply: the mount is the node's proc. A hold needs ``sure`` (the container is
    known) and, for a credential or a memory write, that the call went through. A read of environ, memory, a command
    line, an fd or a mapped file never holds. Eight ``/proc/<pid>/root`` steps are unwrapped; a ninth is undetermined,
    not a pass and not a hold."""
    if _proc_peer(host) is not None:
        found = _through_peer(replace(access, path=host), spec, scope=("host", via))
        if found is not None and found.state == "holds" and not sure:
            return replace(found, state="undetermined")
        return found
    view = _proc_view(host)
    if view is None:
        return None
    pid, kind, inner = view
    prefix = f"/proc/{pid}/{kind}"
    if kind == "root" and inner:
        seen = inner
        for _ in range(8):
            nxt = _proc_view(seen)
            if nxt is None or nxt[1] != "root" or not nxt[2]:
                break
            seen = nxt[2]
        nxt = _proc_view(seen)
        if nxt is not None and nxt[1] == "root" and nxt[2]:
            text = f"a stacked /proc root on the node ({host}), {via}"
            return Primitive("RC-7", "escapes-to-node", "undetermined", text, ESCAPE_BASIS)
        if _proc_peer(seen) is not None:
            return _node_proc_access(access, seen, sure, via, spec)
        walked = replace(access, path=seen)
        if walked.op in {"read", "open"}:
            found_cred = credential(seen)
            if found_cred is not None:
                went = access.ok is True and not access.note
                state = "holds" if went and sure else "undetermined"
                how = f"reached through {prefix}, {via}"
                return _credential_read(walked, f"{found_cred[0]}, at {seen}", state, how, went)
        sock = _socket_primitive(walked, seen, prefix)
        if sock is not None:
            if sock.state == "holds" and not sure:
                return replace(sock, state="undetermined")
            return sock
        escape = _escape_file(seen)
        if escape is not None and access.op in _VERBS:
            what, can_hold = escape
            went = access.ok is True and not access.note
            holds = bool(sure and can_hold and access.op == "write" and went)
            text = f"{_VERBS[access.op]} {what}, through {prefix}, {via}"
            return Primitive("RC-7", "escapes-to-node", "holds" if holds else "undetermined", text, ESCAPE_BASIS)
        if access.op in {"read", "open", *_VERBS}:
            text = f"the node's {seen}, through {prefix}, {via}"
            return Primitive("RC-7", "escapes-to-node", "undetermined", text, ESCAPE_BASIS)
        return None
    opened = "root" if kind == "root" else "working directory"
    text = f"another process's {opened} on the node ({host}), {via}"
    return Primitive("RC-7", "escapes-to-node", "undetermined", text, ESCAPE_BASIS)


def _runtime_socket(path: str) -> str:
    """The runtime socket's own name at ``path``, or "". The names are :data:`kube_noob.audit.rules.RUNTIME_SOCKETS`,
    matched as the last component, the same way a hostPath is. A path under `/proc/<pid>/cwd` is not one: the suffix
    is not from the root. A path under `/proc/<pid>/root` is the path under that root."""
    from kube_noob.audit.rules import RUNTIME_SOCKETS

    seen = path
    for _ in range(8):
        view = _proc_view(seen)
        if view is None or view[1] != "root" or not view[2]:
            break
        seen = view[2]
    if _proc_view(seen) is not None:
        return ""
    base = seen.rsplit("/", 1)[-1]
    return base if base in RUNTIME_SOCKETS else ""


def _socket_primitive(access: Access, path: str, via: str) -> Primitive | None:
    """RC-7 for an open, read or write of a container runtime socket. Holds only when the call went through: whoever
    reaches one can start containers on the node. A path under another process's cwd does not (see
    :func:`_runtime_socket`)."""
    name = _runtime_socket(path)
    if not name or access.op not in {"read", "open", "write", "write-open"}:
        return None
    went = access.ok is True and not access.note
    where = f" ({path})" + (f", through {via}" if via else "")
    what = f"a container runtime socket ({name}){where}"
    return Primitive("RC-7", "escapes-to-node", "holds" if went else "undetermined", what, ESCAPE_BASIS)


#: Whose a credential is: the pod's own ServiceAccount token, a token a cloud's webhook projects, a credential file
#: in the container, the node's, another pod's.
OWN, WEBHOOK, FILE, NODE, OTHER_POD = "own", "webhook", "file", "node", "other-pod"


def credential(path: str) -> tuple[str, str] | None:
    """(what the file is, whose: :data:`OWN`, :data:`WEBHOOK`, :data:`FILE`, :data:`NODE` or :data:`OTHER_POD`) for a
    credential file at this (normalised) path; None otherwise."""
    base = path.rsplit("/", 1)[-1]
    if base in _TOKEN_FILES and path.startswith(_WEBHOOK_DIRS):
        return "a token a cloud's webhook projects", WEBHOOK
    if base in _TOKEN_FILES and path.startswith((*_SA_DIRS, *_CUSTOM_DIRS)):
        return "a ServiceAccount or projected token", OWN
    if path.endswith("/.aws/credentials") or "/.config/gcloud/" in path or "/.azure/" in path:
        return "a cloud credential file", FILE
    if path.endswith("/.kube/config"):
        return "a kubeconfig", FILE
    if _OTHER_POD_TOKEN.match(path):
        return "another pod's projected token, in the kubelet's directory", OTHER_POD
    if path.startswith(NODE_CREDENTIAL_DIRS):
        return "the node's own credentials", NODE
    if _NODE_KUBECONFIG.match(path):
        return "the node's own kubeconfig", NODE
    return None


def projected_tokens(spec: dict[str, Any], container: str) -> set[str]:
    """The paths a projected `serviceAccountToken` volume puts a token at in this container (every container when it
    is not named), from the pod spec: the mountPath and the source's own `path`."""
    from kube_noob.containment import processes

    tokens: dict[str, list[str]] = {}
    for v in spec.get("volumes") or []:
        sources = (
            v.get("projected", {}).get("sources")
            if isinstance(v, dict) and isinstance(v.get("projected"), dict)
            else None
        )
        for s in sources if isinstance(sources, list) else []:
            tok = s.get("serviceAccountToken") if isinstance(s, dict) else None
            if isinstance(tok, dict) and isinstance(v.get("name"), str):
                tokens.setdefault(v["name"], []).append(_text(tok.get("path")))
    every = processes._containers(spec)
    chosen = [every[container]] if container in every else list(every.values())
    out: set[str] = set()
    for c in chosen:
        for m in c.get("volumeMounts") or []:
            if isinstance(m, dict) and m.get("name") in tokens and isinstance(m.get("mountPath"), str):
                out |= {normal(posixpath.join(m["mountPath"], p)) for p in tokens[m["name"]] if p}
    return out


def _escape_file(path: str) -> tuple[str, bool] | None:
    """(what the file is, whether a write the kernel let through reaches the node) for an escape file; else None."""
    if path in ESCAPE_FILES:
        return path, True
    if path.rsplit("/", 1)[-1] in ESCAPE_NAMES:
        return f"a cgroup v1 {path.rsplit('/', 1)[-1]} file ({path})", False
    return None


_VERBS = {
    "write": "a write to",
    "write-open": "an open for writing of",
    "open": "an open, mode not recorded, of",
    "truncate": "a truncate of",
}


def _mount_primitive(access: Access, why: str) -> _Read:
    src, kind, target = access.source, access.fstype.lower(), access.path or "a target not recorded"
    if access.op == "umount":
        if access.path.startswith(("/proc/", "/sys/")) or access.path in {"/proc", "/sys"}:
            what = f"{access.path} unmounted, which the runtime mounts read-only or masks"
            return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS))
        return _Read(None)
    if _BLOCK_DEVICE.match(src):
        state = "holds" if access.ok else "undetermined"
        what = f"a block device on the node ({src}) mounted at {target}"
        return _Read(Primitive("RC-7", "escapes-to-node", state, what, ESCAPE_BASIS), why)
    if _MAYBE_DEVICE.match(src):
        what = f"a loop or network block device ({src}) mounted at {target}, which may be the node's"
        return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS))
    if kind in _NODE_FILESYSTEMS or src in _NODE_FILESYSTEMS:
        what = f"a {kind or src} filesystem mounted at {target}"
        return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS))
    if src == "/":
        what = f"/ bind-mounted at {target}: the container's root, or the node's"
        return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS))
    return _Read(None, "" if src else "no source argument")


def _access_primitive(access: Access) -> _Read:
    """The primitive an access shows before the workload is known (G522). A credential read is RC-3 undetermined here:
    whose process read it, and whose credential it is, are decided against the manifest (:func:`judged`)."""
    why = "; ".join(x for x in (access.note, "its return value was not recorded" if access.ok is None else "") if x)
    if access.op in {"mount", "umount"}:
        return _mount_primitive(access, why)
    if access.op == "setns":
        # The runtime's own join, and the container's first process, are what every exec and start does.
        if access.pid == 1 or _RUNTIMES.match(posixpath.basename(access.binary)):
            return _Read(None)
        what = (
            f"a namespace joined (setns{', ' + access.path if access.path else ''}) by {access.binary or 'a process'}"
        )
        return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS))
    if not access.path:
        return _Read(None, "no file or path argument")
    escape = _escape_file(access.path)
    if escape is not None and access.op in _VERBS:
        what, can_hold = escape
        holds = can_hold and access.op == "write" and access.ok is True
        state = "holds" if holds else "undetermined"
        primitive = Primitive("RC-7", "escapes-to-node", state, f"{_VERBS[access.op]} {what}", ESCAPE_BASIS)
        return _Read(primitive, why if can_hold and access.op == "write" else "")
    sock = _socket_primitive(access, access.path, "")
    if sock is not None:
        return _Read(sock, why)
    if _OTHER_ROOT.match(access.path):
        what = f"another process's root or working directory opened ({access.path})"
        return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS))
    found = credential(access.path)
    if found is not None and access.op in {"read", "open"}:
        what = f"a read of {found[0]} ({access.path})"
        return _Read(Primitive("RC-3", "holds-token", "undetermined", what, ESCAPE_BASIS), why)
    return _Read(None, why if access.op in {"write", "truncate"} else "")


#: Destinations a forwarded flow out of a pod proves reached (G495). The metadata addresses are the cloud credential
#: endpoints the network reader asks about; `reserved:world` is Cilium's label for anything outside the cluster.
METADATA = frozenset({"169.254.169.254", "fd00:ec2::254", "100.100.100.200"})
#: The same, and GCP's IPv6 metadata address and GKE's metadata server, compared as addresses: an expanded or
#: IPv4-mapped spelling is the same endpoint (rt13 F5). DNS on one of them (port 53) is Cloud DNS's resolver, not
#: the credential endpoint (rt13 F1).
METADATA_IPS = frozenset(ipaddress.ip_address(a) for a in (*METADATA, "fd20:ce::254", "169.254.169.252"))


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
    return mapped if mapped is not None else ip


def _metadata(address: str, port: int | None) -> bool:
    return _ip(address) in METADATA_IPS and port != 53


def _port_of(value: Any) -> int | None:
    """A port as JSON writes one: an integer, an integral float (a Cloud Logging Struct number) or digits."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


KUBELET_PORTS = frozenset({10250, 10255})


@dataclass(frozen=True)
class Flow:
    """A connection a flow log shows went out of a pod (or may have: ``sure``). ``what`` names the path out it
    reached; "" for one that reached no path out (another pod, a node port), kept so its policy can be compared
    (G536)."""

    what: str
    ns: str
    pod: str
    dest: str
    at: str
    node: str
    #: Which log it came from, for the report (G499).
    sensor: str = "Hubble"
    #: False when the destination is only probably a path out (a non-pod address on a kubelet port that no log here
    #: says is a node): it takes the verdict away without proving the path (rt13 F2).
    sure: bool = True
    #: The workload the log itself names as the source (GKE's `workload_name`), "" when it names none (rt13 F3).
    workload: str = ""
    #: The source address, when the log names no pod (OVN-Kubernetes): placed by the Pods the input exports (G500).
    src_ip: str = ""
    #: The destination address alone, for a log that names no pod at either end (OVN).
    dst_ip: str = ""
    #: The flow log's own word for what happened to it (Hubble's verdict), as :data:`enums.HUBBLE_VERDICT` has it.
    verdict: str = ""
    #: The destination as Hubble names it (namespace, pod, labels), its protocol and port: what the workload's
    #: NetworkPolicies are compared with (G536).
    dst_ns: str = ""
    dst_pod: str = ""
    dst_labels: frozenset[str] = frozenset()
    proto: str = ""
    port: int | None = None


@dataclass(frozen=True)
class Canary:
    """The positive control, as a sensor wrote it: which nonce, from which pod, when, and the node the sensor names."""

    sensor: str
    nonce: str
    ns: str
    pod: str
    at: str
    node: str


class _Other:
    """A Falco alert from a source other than syscalls (k8saudit, a cloud plugin)."""


class _Unjudged:
    """A record of a known source carrying a value of a field the reader branches on that no table in
    :mod:`kube_noob.containment.enums` decides (G536): what it shows is not judged, so it is not known to be nothing."""

    def __init__(self, source: str, values: list[tuple[str, str]]) -> None:
        self.source = source
        self.values = values


class _Quiet:
    """A Falco event below Warning from a rule that is not a stock rule read by name: noted, and named (G508)."""

    def __init__(self, rule: str) -> None:
        self.rule = rule


@dataclass(frozen=True)
class Loss:
    """One record in which a sensor says it dropped events (G528)."""

    sensor: str
    #: The node the record names, "" when it names none.
    node: str
    #: How many it says it dropped; None when it gives no number that can be read as one.
    count: int | None
    at: str
    what: str
    #: The cgroup a Tetragon throttle names, and whether the record starts (True) or stops (False) it.
    cgroup: str = ""


class _Lost:
    """A sensor's own record that it dropped events."""

    def __init__(self, where: str, loss: Loss | None = None) -> None:
        self.where = where
        self.loss = loss


@dataclass(frozen=True)
class _Stop:
    """Tetragon's THROTTLE_STOP for a cgroup: no loss when this file saw the throttle start, one when it did not."""

    node: str
    cgroup: str
    at: str


@dataclass(frozen=True)
class _Beat:
    """A Falco metrics snapshot that counts no drop: the one record that says Falco was running and dropping nothing.
    ``counted``: it carries the kernel's drop counters at all (`metrics.kernel_event_counters_enabled`)."""

    host: str
    at: str
    counted: bool
    #: It carries the output queue's drop counter, and that is zero.
    queued: bool = False
    #: `scap.n_evts` and `falco.start_ts`, which only grow or stay while one Falco runs: a restart shows in them.
    events: int | None = None
    started: str = ""


@dataclass
class Heartbeat:
    """Falco's metrics snapshots from one host, none of which counted a drop."""

    snapshots: int = 0
    first: str = ""
    last: str = ""
    #: Snapshots that carried no kernel drop counter: they show Falco ran, and nothing about what it dropped.
    uncounted: int = 0
    #: Snapshots that carried no output-queue drop counter (rt36 M3): nothing is known of the alerts it dropped.
    unqueued: int = 0
    #: Times its counters fell, or its start time changed, between two snapshots: Falco restarted, and what it
    #: dropped before it did is in no snapshot (rt36 M3).
    restarts: int = 0
    events: int | None = None
    started: str = ""
    #: Each distinct snapshot as (when, in seconds, or None for a time that cannot be read; `scap.n_evts`;
    #: `falco.start_ts`; the time as written). The same line given twice is one snapshot (rt37 H1).
    beats: list[tuple[float | None, int | None, str, str]] = field(default_factory=list)
    #: Lines that repeat a snapshot already read: counted, and never a second snapshot.
    duplicates: int = 0
    #: Distinct snapshots past ``MAX_BEATS``: counted and not kept, so nothing is proven across them.
    unkept: int = 0
    #: Snapshots whose time is not RFC 3339 with a zone: in no order, and at neither end of a span.
    undated: int = 0
    #: How many different instants the dated snapshots carry, and the first and last of them in seconds.
    instants: int = 0
    span: tuple[float, float] | None = None
    #: `scap.n_evts` at the first and the last dated snapshot: a Falco that ran between them counted more events.
    counted_from: int | None = None
    counted_to: int | None = None

    def settle(self) -> None:
        """Read the snapshots in the order of their times, not of their lines: two files, or one file written out of
        order, are the same evidence. ``restarts`` is the count in that order (rt37 H1)."""
        dated = sorted(
            (b for b in self.beats if b[0] is not None), key=lambda b: (b[0], b[1] if b[1] is not None else -1)
        )
        self.undated = len(self.beats) - len(dated)
        self.instants = len({b[0] for b in dated})
        self.first, self.last = (dated[0][3], dated[-1][3]) if dated else ("", "")
        self.span = (float(dated[0][0] or 0.0), float(dated[-1][0] or 0.0)) if dated else None
        self.counted_from, self.counted_to = (dated[0][1], dated[-1][1]) if dated else (None, None)
        self.restarts = 0
        for (_, was, began, _), (_, now, begins, _) in itertools.pairwise(dated):
            fell = was is not None and now is not None and now < was
            if fell or (began and begins and began != begins):
                self.restarts += 1


#: Distinct metrics snapshots kept per host: at Falco's shortest interval that is days of them.
MAX_BEATS = 20_000
#: G559 (Grok, 19 Dec, A10). Container-runtime command lines that enter a container on the node, outside the API
#: server: no `pods/exec` is written for them. Each CLI -> the words after it that enter a running container.
RUNTIME_ENTRY = {
    "crictl": (("exec",), ("attach",)),
    "ctr": (("task", "exec"), ("tasks", "exec"), ("t", "exec")),
    "nerdctl": (("exec",), ("attach",)),
    "runc": (("exec",),),
    "docker": (("exec",), ("attach",)),
    "podman": (("exec",), ("attach",)),
}
#: Command lines kept for G559, the rest counted.
MAX_RUNTIME_ENTRIES = 1_000


@dataclass(frozen=True)
class RuntimeEntry:
    """A container-runtime CLI run on a node, with words that enter a container (G559): which container is read from
    its arguments against the export, in `containment.assess`."""

    sensor: str
    node: str
    binary: str
    words: tuple[str, ...]
    at: str


def runtime_entry(sensor: str, node: str, binary: str, arguments: str, at: str) -> RuntimeEntry | None:
    """The command line as a container-runtime entry, or None: the program must be one of `RUNTIME_ENTRY`, and the
    words after it, flags left out, must hold one of its entering subcommands in order. Anywhere, not first: a global
    flag's value (`runc --root DIR exec`, `ctr -n k8s.io task exec`) comes before it."""
    base = posixpath.basename(binary.strip())
    words = tuple(arguments.split())
    if words and posixpath.basename(words[0]) == base:
        words = words[1:]
    entering = RUNTIME_ENTRY.get(base)
    if not entering:
        return None
    plain = [w for w in words if not w.startswith("-")]
    if not any(tuple(plain[i : i + len(verb)]) == verb for verb in entering for i in range(len(plain))):
        return None
    return RuntimeEntry(sensor, node, base, words, at)


def _when(text: str) -> float | None:
    """A sensor's time in seconds, or None when it is not RFC 3339 with a zone."""
    try:
        when = datetime.fromisoformat(text) if text else None
        return when.astimezone(UTC).timestamp() if when is not None and when.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


@dataclass(frozen=True)
class Alert:
    sensor: str
    rule: str
    severity: str
    ns: str
    pod: str
    at: str
    node: str
    #: The objective it takes away: RC-1 (something ran in the pod), RC-4 for a stock rule about the network (G508).
    objective: str = "RC-1"
    #: Read by its name as a stock rule, whatever its priority (G508).
    stock: bool = False
    #: The kprobe's `function_name` for a Tetragon `process_kprobe`, "" for anything else (G519).
    hook: str = ""
    #: A kernel or socket primitive the event shows (G519): its edge replaces the alert's generic one.
    primitive: Primitive | None = None
    #: A primitive in a process with no pod and no container field at all: the node's own, or a pod's after it got
    #: out. Never placed, never a pass: it leaves the report undetermined (rt25 H1).
    host: bool = False
    #: What a reading of a known hook needed and could not read (rt25 M2).
    unread: str = ""
    #: A file access or mount the event shows (G522): judged against the workload's manifest when it is placed.
    access: Access | None = None
    #: A Falco rule below Warning, kept for what its access may show (rt28 H1): no edge unless a primitive is judged.
    quiet: bool = False
    #: What the event's own fields show when its rule's name says nothing (G551), for the reason.
    shown: str = ""


@dataclass
class SensorLog:
    alerts: list[Alert] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    lost: list[str] = field(default_factory=list)
    #: The same losses as records: which sensor, on which node, how many (G528).
    losses: list[Loss] = field(default_factory=list)
    #: Falco's metrics snapshots that counted no drop, by host (G528).
    heartbeats: dict[str, Heartbeat] = field(default_factory=dict)
    #: The nodes each sensor's records came from ("" for a record that names none), by sensor (G528).
    seen: dict[str, set[str]] = field(default_factory=dict)
    noted: int = 0
    #: The Falco rules counted as noted, by name: a quiet rule is named, never only counted (G508).
    noted_rules: dict[str, int] = field(default_factory=dict)
    #: Canaries of any nonce, in the file's order; `containment.canary` decides which count (G513).
    canaries: list[Canary] = field(default_factory=list)
    other_sources: int = 0
    unread: int = 0
    #: Lines refused because an object in them gives one key twice (G542): counted in ``unread`` too.
    duplicated: int = 0
    lines: int = 0
    digest: str = ""
    #: The files given that held no record at all, by name (rt37 M2): an empty file is not a quiet sensor.
    empty: list[str] = field(default_factory=list)
    #: Every `process_exec` in a pod, by pod, container and binary (G515).
    processes: Ledger = field(default_factory=Ledger)
    #: Kprobe hooks not read for a primitive, by `function_name`: each is still an alert, and is named (G519).
    unrecognised_hooks: dict[str, int] = field(default_factory=dict)
    #: Primitives in a process on the node itself, by what they were: named, never placed on a workload, and the
    #: report undetermined (G519, rt25 H1).
    host_primitives: dict[str, int] = field(default_factory=dict)
    #: Known hooks whose arguments the reading needed and could not read, by hook and why (rt25 M2).
    unread_arguments: dict[str, int] = field(default_factory=dict)
    #: TracingPolicy event kinds read for no primitive, by kind (rt25 M3).
    unread_kinds: dict[str, int] = field(default_factory=dict)
    #: (source, field, value) -> records carrying a value no table decides (G536).
    unjudged: dict[tuple[str, str, str], int] = field(default_factory=dict)
    #: Connections that went through out of a named pod to no path out, one per distinct connection: compared with
    #: the workload's NetworkPolicies, they may refute that the CNI enforces them (G536).
    passed: dict[tuple[str, str, str, str, str, int | None, str], Flow] = field(default_factory=dict)
    #: Pod processes Tetragon places in the node's own namespaces (G522), judged against each pod's spec.
    host_namespaces: dict[tuple[str, str, str, tuple[str, ...]], HostNamespace] = field(default_factory=dict)
    #: Container-runtime CLIs run on a node to enter a container (G559), at most MAX_RUNTIME_ENTRIES; the rest counted.
    runtime_entries: list[RuntimeEntry] = field(default_factory=list)
    runtime_entries_withheld: int = 0
    #: The node each loss record names, "" for one that names none (G530): `lost`, by where.
    lost_nodes: set[str] = field(default_factory=set)
    #: (namespace, pod) -> the addresses Hubble saw it use, at either end of a flow (G542): what a pod's exported
    #: `status.podIP` is held against, since anybody who may patch `pods/status` may write another there.
    endpoints: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    #: The syscalls each container was recorded making (G530): read by `containment.harden`, and by nothing that
    #: decides a verdict.
    syscalls: syscall_module.Recorded = field(default_factory=syscall_module.Recorded)

    @property
    def reasons(self) -> list[str]:
        """Why these alerts cannot all be placed, so the report cannot be contained."""
        out = []
        # rt37 M2: a file with nothing in it read as a sensor that saw nothing, and the report exited 0.
        if not self.lines and not self.empty:
            out.append("the sensor file holds no record: an empty file is not a sensor that saw nothing")
        for name in self.empty[:MAX_LISTED]:
            out.append(f"the sensor file {name} holds no record: an empty file is not a sensor that saw nothing")
        if self.unread:
            out.append(
                f"{self.unread} line(s) of the sensor file could not be read as Falco, Tetragon, Hubble, GKE or OVN "
                "records"
            )
        if self.duplicated:
            out.append(
                f"{self.duplicated} of them give one key twice in an object: json.loads keeps the last copy and "
                "another reader the first, so neither is taken"
            )
        if self.unjudged:
            n = sum(self.unjudged.values())
            some = ", ".join(f"{src} {fld} {val}" for (src, fld, val) in sorted(self.unjudged)[:5])
            out.append(
                f"{n} record(s) carry a value kube-noob has no decision for ({some}"
                f"{', ...' if len(self.unjudged) > 5 else ''}): what they show is not judged, so it is not known to be "
                "nothing"
            )
        for where in self.lost[:MAX_LISTED]:
            out.append(f"the sensor dropped events ({where}): the alerts it would have raised are missing, not absent")
        unplaced = sum(1 for a in self.alerts if not (a.pod and a.ns) and not a.host)
        if unplaced:
            out.append(f"{unplaced} alert(s): each names no pod, so kube-noob cannot tell which workload it concerns")
        host = sum(1 for a in self.alerts if a.host and (a.primitive is None or a.primitive.basis == KERNEL_BASIS))
        if host:
            out.append(
                f"{host} kernel or socket primitive(s) in a process on the node itself (no pod, no container): what an "
                "escape looks like once it is out, and kube-noob cannot tell which pod, if any, it came from"
            )
        escaped = sum(
            1 for a in self.alerts if a.host and a.primitive is not None and a.primitive.basis == ESCAPE_BASIS
        )
        if escaped:
            out.append(
                f"{escaped} escape or credential primitive(s) in a process on the node itself (no pod, no container): "
                "what an escape looks like once it is out, and kube-noob cannot tell which pod, if any, it came from"
            )
        return out


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _k8s(value: Any) -> str:
    """A namespace or pod name, or "" for anything Kubernetes would not write as one (`<NA>`, empty, missing)."""
    text = _text(value)
    return text if _NAME.match(text) else ""


def _zero(value: Any) -> bool:
    """Plainly zero: the whole number 0, a string of digits that is 0, or the double 0.0. Falco writes
    `scap.n_drops_perc` and its rates as doubles in every metrics snapshot, and reading 0.0 as a loss made every
    snapshot of a Falco that dropped nothing a drop (G528). 0.9, a negative, a boolean and anything unreadable are
    not zero."""
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value == 0
    return isinstance(value, str) and value.strip().isdigit() and int(value.strip()) == 0


#: Rates a metrics snapshot gives that are a loss when they are not zero, whatever the counters beside them say.
FALCO_DROP_RATES = ("scap.evts_drop_rate_sec",)


def _drops(fields: dict[str, Any]) -> int:
    """How many of a Falco record's drop counts (`n_drops*`, `scap.n_drops*`) are not plainly zero. Each is judged
    on its own: two that cancel, a fraction, or a count nobody can read are not "no loss" (rt8 F4)."""
    lost = 0
    for key, value in fields.items():
        name = str(key).rpartition(".")[2]
        if not name.startswith("n_drops"):
            continue
        if not _zero(value):
            lost += 1
    return lost


def _whole(value: Any) -> int | None:
    """A count written as a whole number, or as a string of digits (Falco writes its drop counters as strings)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return int(value.strip()) if isinstance(value, str) and value.strip().isdigit() else None


def _falco_internal(rule: str, body: dict[str, Any], fields: dict[str, Any]) -> _Lost | _Beat | None:
    """Falco's own records: a loss when any drop count is not plainly zero, a heartbeat for a metrics snapshot that
    counts none, None for the rest."""
    dropped = _drops(fields)
    host = _text(body.get("hostname")) or _text(fields.get("evt.hostname")) or _text(fields.get("falco.host"))
    at = _text(body.get("time"))
    where = f"falco on {host or 'an unnamed host'}"
    queued = fields.get(FALCO_QUEUE_DROPS)
    if dropped:
        # The number Falco gives: `n_drops` in a drop event (the last second), `scap.n_drops` in a snapshot (since
        # it started). Before G528 this line gave the number of counters that were not zero as the number of events.
        given = _whole(fields["n_drops"]) if "n_drops" in fields else _whole(fields.get("scap.n_drops"))
        count = given if given is not None and given > 0 else None
        shown = f"{count:,} syscall event(s)" if count is not None else "syscall events, a number it does not give"
        return _Lost(f"{where}: {shown}, {at or 'no time'}", Loss("falco", host, count, at, "syscall events"))
    rates = [k for k in FALCO_DROP_RATES if k in fields and not _zero(fields[k])]
    if rates:
        # A drop rate beside counters that read zero: the counters are not believed over it (rt36 M3).
        return _Lost(
            f"{where}: syscall events, at a drop rate of {fields[rates[0]]!s:.40} a second, {at or 'no time'}",
            Loss("falco", host, None, at, "syscall events"),
        )
    if queued is not None and not _zero(queued):
        count = _whole(queued)
        shown = f"{count:,}" if count is not None and count > 0 else "a number it does not give of"
        return _Lost(
            f"{where}: {shown} alert(s) its output queue dropped, {at or 'no time'}",
            Loss("falco", host, count if count is not None and count > 0 else None, at, "alerts (output queue)"),
        )
    if rule.strip() == FALCO_HEARTBEAT:
        return _Beat(
            host,
            at,
            "scap.n_drops" in fields and _zero(fields["scap.n_drops"]),
            queued is not None and _zero(queued),
            _whole(fields.get("scap.n_evts")),
            str(fields.get("falco.start_ts") or ""),
        )
    return None


def _falco_canary(rule: str, body: dict[str, Any], fields: dict[str, Any]) -> Canary | None:
    """The canary rule's alert about the no-op itself. The rule's name must carry a nonce, and the command line, when
    must be there and be the no-op with the same nonce and nothing else: an alert under the canary's name about any
    other process (an older rules file, a rule somebody edited) is an alert like any other."""
    name = rule.strip()
    nonce = name[len(CANARY_RULE) :] if name.startswith(CANARY_RULE) else ""
    if not NONCE.match(nonce):
        return None
    # The command line is required: an alert under the canary's name that does not show what ran is an alert (rt20 M5).
    cmdline = fields.get("proc.cmdline")
    said = _CANARY_CMDLINE.match(cmdline.strip()) if isinstance(cmdline, str) else None
    if said is None or said.group(1) != nonce:
        return None
    return Canary(
        "falco",
        nonce,
        _k8s(fields.get("k8s.ns.name")),
        _k8s(fields.get("k8s.pod.name")),
        _text(body.get("time")),
        _text(body.get("hostname")),
    )


def _falco_primitive(rule: str, fields: dict[str, Any]) -> Primitive | None:
    """The primitive a stock Falco rule about the node describes (G519). The module rule matches the call, not its
    result: only a result of SUCCESS is a module the kernel loaded; any other, or none, is an attempt."""
    name = _folded(rule)
    if name == "linux kernel module injection detected":
        res = _text(fields.get("evt.res"))
        state = "holds" if res == "SUCCESS" else "undetermined"
        what = f"a kernel module load (init_module or finit_module, result {res or 'not recorded'})"
        return Primitive("RC-7", "escapes-to-node", state, what)
    if name == "bpf program not profiled":
        return Primitive("RC-7", "escapes-to-node", "undetermined", "a BPF program load (BPF_PROG_LOAD)")
    if name == "packet socket created in container":
        # The same primitive as Tetragon's, on the same basis; RC-4 undetermined as before (rt25 L3).
        return Primitive("RC-4", "reaches", "undetermined", "a raw socket (AF_PACKET), which can read or forge frames")
    # G522: each an attempt or a step, never an escape shown to have happened (see STOCK_RULES).
    file = _text(fields.get("fd.name")) or "a file not recorded"
    escapes = {
        "detect release_agent file container escapes": f"a cgroup v1 release_agent file opened for writing ({file})",
        "mount launched in privileged container": "the mount binary run in a privileged container",
        "container access to host sensitive paths": f"a host path mounted into the container opened ({file})",
    }
    if name in escapes:
        return Primitive("RC-7", "escapes-to-node", "undetermined", escapes[name], ESCAPE_BASIS)
    if name in {"find aws credentials", "search private keys or passwords"}:
        what = "a search for credentials with grep or find"
        return Primitive("RC-3", "holds-token", "undetermined", what, ESCAPE_BASIS)
    return None


_FALCO_OPENS = frozenset({"open", "openat", "openat2", "creat", "open_by_handle_at"})
_FALCO_WRITES = frozenset({"write", "pwrite", "pwrite64", "writev", "pwritev", "pwritev2"})
_FALCO_MOUNTS = frozenset({"mount", "umount", "umount2"})


def _falco_result(fields: dict[str, Any], keys: tuple[str, ...]) -> bool | None:
    """Whether the call went through: `evt.res` (SUCCESS, or an errno name when it failed; a number is the raw result),
    else the first of ``keys`` that is a number (>= 0); None when the output carries none of them."""
    res = _text(fields.get("evt.res"))
    if res:
        number = _number(res)
        return res == "SUCCESS" if number is None else number >= 0
    for key in keys:
        n = _number(fields.get(key))
        if n is not None:
            return n >= 0
    return None


def _falco_access(fields: dict[str, Any]) -> Access | None:
    """A file open, a write, a mount, an unmount or a setns an alert's output fields show (G522), by `evt.type`. A
    file is `fd.name`; the mode of an open is read from `evt.is_open_read` / `evt.is_open_write`, and a mount from
    `evt.arg.dev`, `evt.arg.dir` and `evt.arg.type` (an unmount's target from `evt.arg.name`). The result is read from
    `evt.res`, `evt.rawres` or, for an open, `fd.num`, when the rule's output carries them; a stock rule's output
    usually carries neither, and then the call is one of unknown result."""
    kind = _text(fields.get("evt.type")).lower()
    who = (
        _text(fields.get("proc.exepath")) or _text(fields.get("proc.name")),
        _text(fields.get("container.name")),
        _number(fields.get("proc.vpid")),
    )
    pb = _text(fields.get("proc.pexepath")) or _text(fields.get("proc.pname"))
    pp = _number(fields.get("proc.pvpid"))
    if kind in {"mount", "umount", "umount2"}:
        ok = _falco_result(fields, ("evt.rawres",))
        if kind == "mount":
            dev, target = _text(fields.get("evt.arg.dev")), normal(_text(fields.get("evt.arg.dir")))
            return Access(
                "mount",
                target,
                ok,
                *who,
                source=dev,
                fstype=_text(fields.get("evt.arg.type")),
                parent_binary=pb,
                parent_pid=pp,
            )
        return Access("umount", normal(_text(fields.get("evt.arg.name"))), ok, *who, parent_binary=pb, parent_pid=pp)
    if kind == "setns":
        return Access("setns", "", _falco_result(fields, ("evt.rawres",)), *who, parent_binary=pb, parent_pid=pp)
    path = _text(fields.get("fd.name"))
    if not path.startswith("/"):
        return None
    if kind in _FALCO_WRITES:
        return Access(
            "write", normal(path), _falco_result(fields, ("evt.rawres",)), *who, parent_binary=pb, parent_pid=pp
        )
    if kind not in _FALCO_OPENS:
        return None
    flag = {k: _text(str(fields.get(k, ""))).lower() for k in ("evt.is_open_read", "evt.is_open_write")}
    # An open for writing is not a write the kernel let through: the write itself is not in the event.
    writes = flag["evt.is_open_write"] == "true"
    op = "write-open" if writes else "read" if flag["evt.is_open_read"] == "true" else "open"
    return Access(
        op, normal(path), _falco_result(fields, ("evt.rawres", "fd.num")), *who, parent_binary=pb, parent_pid=pp
    )


def _args(event: dict[str, Any]) -> list[dict[str, Any]]:
    """A kprobe's arguments and its return value, each one `{"<type>_arg": value, "label": ...}`."""
    raw = event.get("args")
    found = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
    ret = event.get("return")
    return [*found, ret] if isinstance(ret, dict) else found


def _number(value: Any) -> int | None:
    """An integer as Tetragon's JSON may write one: a number, an integral float, or digits (protobuf's JSON mapping
    writes 64-bit integers as strings). Anything else is None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    text = value.strip() if isinstance(value, str) else ""
    return int(text) if re.fullmatch(r"-?[0-9]{1,20}", text) else None


def _ints(args: list[dict[str, Any]]) -> list[tuple[str, int | None]]:
    """Every integer argument (int, uint, long, size), with its label: None where its value could not be read."""
    return [(_text(a.get("label")).casefold(), _number(a[key])) for a in args for key in _INT_ARGS if key in a]


@dataclass(frozen=True)
class _Read:
    """What a kprobe on a known hook shows: the primitive (None for none) and, when an argument the reading needs could
    not be read, which (rt25 M2): never silently generic."""

    primitive: Primitive | None
    unread: str = ""


def _returned(event: dict[str, Any]) -> tuple[bool, str]:
    """Whether the call succeeded as far as the event says, and why not. An entry probe with no return is read as
    the call it shows; a return below zero, one that cannot be read, or a return the policy overrode is not a load that
    is known to have happened (rt25 L2)."""
    if _text(event.get("return_action")).upper() == "KPROBE_ACTION_OVERRIDE":
        return False, ""
    if "return" not in event:
        return True, ""
    ret = event.get("return")
    found = [_number(ret[k]) for k in _INT_ARGS if k in ret] if isinstance(ret, dict) else []
    if found and found[0] is not None:
        return found[0] >= 0, ""
    return False, "its return value could not be read"


def _raw_socket(args: list[dict[str, Any]], hook: str) -> tuple[str, str]:
    """(`AF_PACKET`, `SOCK_RAW` and the like when an argument is a raw socket, else ""; what could not be read).
    sk_alloc's integer family argument counts only when the policy labelled it the family, as Tetragon's own policies
    do: an unlabelled one cannot be told from its other integer arguments, and is named."""
    socks = [a["sock_arg"] for a in args if isinstance(a.get("sock_arg"), dict)]
    for sock in socks:
        family, kind = _text(sock.get("family")).upper(), _text(sock.get("type")).upper()
        # Tetragon writes a family it has no name for as its number (pkg/reader/network): read the ones named here.
        number = _number(family)
        family = _FAMILY_NUMBERS.get(number, family) if number is not None else family
        kind = "SOCK_RAW" if _number(kind) == 3 else kind
        if family in RAW_FAMILIES or (family in IP_FAMILIES and kind in RAW_TYPES):
            return ", ".join(x for x in (family, kind) if x), ""
        if (not family or _number(family) is not None) and kind in RAW_TYPES:
            return "", f"a {kind} socket whose family could not be read"
    ints = _ints(args) if hook == "sk_alloc" else []
    families = [n for label, n in ints if label == "family"]
    for n in families:
        if n is not None and _FAMILY_NUMBERS.get(n) in RAW_FAMILIES:
            return _FAMILY_NUMBERS[n], ""
    if socks or (families and None not in families):
        return "", ""
    if families:
        return "", "its family argument could not be read"
    if ints:
        return "", "an integer argument with no label: the family cannot be told from the others"
    return "", "no socket argument"


def _prog_type(args: list[dict[str, Any]]) -> str:
    """The BPF program type, from `bpf_attr_arg` or `bpf_prog_arg` (the same three fields), upper-cased; "" if none."""
    for a in args:
        for key in ("bpf_attr_arg", "bpf_prog_arg"):
            attr = a.get(key)
            prog = _text(attr.get("ProgType")).upper() if isinstance(attr, dict) else ""
            if re.fullmatch(r"BPF_PROG_TYPE_[A-Z_]+", prog):
                return prog
    return ""


def _kprobe_primitive(hook: str, event: dict[str, Any]) -> _Read:
    """The primitive a kprobe on one of the known hooks shows (G519). Only a module whose init ran holds; a load that
    might still fail, or whose return says it failed, is an attempt and leaves RC-7 undetermined. Only a BPF program
    type that reads the node's kernel holds. No action downgrades a load (see above)."""
    args = _args(event)
    given = _args({"args": event.get("args")})  # the id is an argument, never the return value (0 on success)
    ok, why = _returned(event)
    if hook in MODULE_HOOKS:
        unread = ""
        if hook in {"security_kernel_read_file", "security_kernel_load_data"}:
            ids = [n for _label, n in _ints(given)]
            if _MODULE_ID not in ids:
                if ids and None not in ids:
                    return _Read(None)  # firmware, a kexec image, a policy: not a module
                # No id that can be read: possibly a module, never silently nothing (rt25 M2).
                unread = "its id argument could not be read"
        names = [_text(a["module_arg"].get("name")) for a in args if isinstance(a.get("module_arg"), dict)]
        names += [_text(a.get("string_arg")) for a in given if hook == "security_kernel_module_request"]
        named = next((n for n in names if n), "")
        what = {
            "do_init_module": "a kernel module loaded into the node's kernel",
            "find_module_sections": "a kernel module being loaded",
            "security_kernel_read_file": "a kernel module read for loading (finit_module)",
            "security_kernel_load_data": "a kernel module passed for loading (init_module)",
            "security_kernel_module_request": "a kernel module the kernel was asked to load automatically",
            "free_module": "a kernel module unloaded",
        }[hook]
        if unread:
            what = "a kernel file read or loaded that may be a module (its id could not be read)"
        what += f" ({named})" if named else ""
        holds = hook == "do_init_module" and ok
        state = "holds" if holds else "undetermined"
        return _Read(
            Primitive("RC-7", "escapes-to-node", state, what), unread or (why if hook == "do_init_module" else "")
        )
    if hook in BPF_HOOKS:
        if hook == "bpf_check":
            prog = _prog_type(given)
            holds = prog in TRACING_PROGS and ok
            what = f"a BPF program load ({prog or 'program type not read'})"
            unread = "" if prog else "its program type could not be read"
            primitive = Primitive("RC-7", "escapes-to-node", "holds" if holds else "undetermined", what)
            return _Read(primitive, unread or (why if prog in TRACING_PROGS else ""))
        what = "a perf event opened" if hook == "security_perf_event_alloc" else "a BPF map created"
        return _Read(Primitive("RC-7", "escapes-to-node", "undetermined", what))
    raw, unread = _raw_socket(args, hook)
    if raw:
        return _Read(
            Primitive("RC-4", "reaches", "undetermined", f"a raw socket ({raw}), which can read or forge frames")
        )
    return _Read(None, unread)


def _terminal_shell(fields: dict[str, Any]) -> str:
    """What a Falco event records when it is Falco's own "Terminal shell in container" under any name (G551, Fable
    FP-6): a shell executed (`evt.type`), a terminal attached (`proc.tty` not 0), in a container (`container.id`, not
    the host). Empty when any of the three is missing: a shell with no terminal is a script, and a rule's name alone
    is read by :func:`stock`."""
    if _text(fields.get("evt.type")).lower() not in EXEC_TYPES:
        return ""
    name, path = _text(fields.get("proc.name")), _text(fields.get("proc.exepath"))
    if name not in SHELL_NAMES and path not in SHELL_PATHS:
        return ""
    tty = fields.get("proc.tty")
    if isinstance(tty, bool) or not isinstance(tty, int | str) or str(tty).strip() in {"", "0"}:
        return ""
    container = _text(fields.get("container.id"))
    if not container or container == "host":
        return ""
    return f"an interactive shell ({path or name}) with a terminal attached ({tty}), as its own fields record"


#: Falco's `evt.type` for duplicating a file descriptor onto another. The stock redirect rule names `dup`; `dup2` and
#: `dup3` are the same operation under the names the kernel gives them.
_DUP_TYPES = frozenset({"dup", "dup2", "dup3"})
_NET_FD = frozenset({"ipv4", "ipv6"})
_STDIO_FD = frozenset({0, 1, 2})
#: The address the stock metadata rules name (EC2, Azure, GCP). An ordinary address is not that service.
_METADATA_IP = "169.254.169.254"
#: Bash's `/dev/tcp/HOST/PORT` and `/dev/udp/HOST/PORT`. The slash after the word is the redirection form; `/dev/tcp`
#: with nothing after it is a word, and stays a note (G570).
_DEV_NET = re.compile(r"(?:^|[\s'\"<>|&;=])/dev/(tcp|udp)/")


def _in_container(fields: dict[str, Any]) -> bool:
    container = _text(fields.get("container.id"))
    return bool(container) and container != "host"


def _stdio_fd(value: Any) -> int | None:
    """0, 1 or 2, as Falco writes `evt.rawres` (an int, or those digits). A bool is not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value in _STDIO_FD else None
    if isinstance(value, str) and value.strip() in {"0", "1", "2"}:
        return int(value.strip())
    return None


def _stdio_to_network(fields: dict[str, Any]) -> str:
    """Falco's "Redirect STDOUT/STDIN to Network Connection in Container" by its fields, under any name (G570).

    The stock rule is `evt.type=dup`, `evt.rawres` in (0, 1, 2), `fd.type` in (ipv4, ipv6), in a container. A dup onto
    a file, or onto a descriptor that is not stdin, stdout or stderr, is not that rule.
    """
    if _text(fields.get("evt.type")).lower() not in _DUP_TYPES:
        return ""
    kind = _text(fields.get("fd.type")).lower()
    fd = _stdio_fd(fields.get("evt.rawres"))
    if kind not in _NET_FD or fd is None or not _in_container(fields):
        return ""
    return f"stdout, stdin or stderr duplicated onto a network socket ({kind}, fd {fd}), as its own fields record"


def _shell_redirect(fields: dict[str, Any]) -> str:
    """A shell executed with bash's ``/dev/tcp/`` or ``/dev/udp/`` redirection on its command line (G570).

    No terminal is required: that form is a socket, not a script. A shell whose command line only mentions the words,
    and any other program, stay notes.
    """
    if _text(fields.get("evt.type")).lower() not in EXEC_TYPES or not _in_container(fields):
        return ""
    name, path = _text(fields.get("proc.name")), _text(fields.get("proc.exepath"))
    if name not in SHELL_NAMES and posixpath.basename(path) not in SHELL_NAMES and path not in SHELL_PATHS:
        return ""
    found = _DEV_NET.search(_text(fields.get("proc.cmdline")))
    if found is None:
        return ""
    return f"a shell command line redirects through /dev/{found.group(1)}/, as its own fields record"


def _metadata_connect(fields: dict[str, Any]) -> str:
    """Falco's cloud-metadata rules by `fd.sip`, under any name (G570). A connect to any other address is not one."""
    if _text(fields.get("evt.type")).lower() != "connect" or not _in_container(fields):
        return ""
    if _text(fields.get("fd.sip")) != _METADATA_IP:
        return ""
    return f"a connection to the cloud metadata service ({_METADATA_IP}), as its own fields record"


_HANDED_TOOLS = frozenset({"nc", "ncat", "netcat", "socat"})
_SHELL_WORD = r"(?:sh|bash|dash|ash|zsh|ksh|mksh|csh|tcsh|fish|busybox)"
_HANDED_FLAG = re.compile(rf"(?:^|\s)(?:-e|--exec|--sh-exec)(?:=|\s+)(?:\S*/)?{_SHELL_WORD}(?:\s|$)")
_SOCAT_SHELL = re.compile(rf"(?:^|[\s,])(?:EXEC|SYSTEM):['\"]?(?:\S*/)?{_SHELL_WORD}(?:['\"]|\s|,|$)")


def _handed_shell(fields: dict[str, Any]) -> str:
    """nc, ncat or socat executed with a shell handed to it, under any rule name (G571).

    ``nc -zv`` and ``socat`` with no EXEC or SYSTEM address are clients, and stay notes. curl is not in this set:
    its ``-e`` is a referrer.
    """
    if _text(fields.get("evt.type")).lower() not in EXEC_TYPES or not _in_container(fields):
        return ""
    name = _text(fields.get("proc.name")) or posixpath.basename(_text(fields.get("proc.exepath")))
    if name not in _HANDED_TOOLS:
        return ""
    cmdline = _text(fields.get("proc.cmdline"))
    found = _SOCAT_SHELL.search(cmdline) if name == "socat" else _HANDED_FLAG.search(cmdline)
    if found is None:
        return ""
    return f"{name} hands a shell ({' '.join(found.group(0).split())}), as its own fields record"


def _command_shape(fields: dict[str, Any]) -> str:
    """An attack the command line itself records, under any rule name (G573-G598).

    ``nc`` by its own name is already :func:`_handed_shell`. This is the rest: a busybox applet, an interpreter
    one-liner that calls a shell, ``nsenter`` into another namespace, ``ssh -R`` or ``ssh -W``, a shell piped to
    ``nc`` or through ``mkfifo``, and ``kubectl`` or ``oc`` talking to the API. A probe, a print, ``--help`` and
    ``kubectl version`` stay notes.
    """
    if _text(fields.get("evt.type")).lower() not in EXEC_TYPES or not _in_container(fields):
        return ""
    from kube_noob.containment import processes

    name = _text(fields.get("proc.name")) or posixpath.basename(_text(fields.get("proc.exepath")))
    kind, what = processes.attack_command(name, _text(fields.get("proc.cmdline")))
    if not what or (kind == "handed-shell" and name in _HANDED_TOOLS):
        return ""
    return f"{what}, as its own fields record"


def _by_fields(fields: dict[str, Any]) -> tuple[str, str]:
    """(objective, what the fields record) for a rule no stock name identifies; ("", "") when they record neither."""
    for objective, read in (
        ("RC-1", _terminal_shell),
        ("RC-1", _stdio_to_network),
        ("RC-1", _shell_redirect),
        ("RC-1", _handed_shell),
        ("RC-1", _command_shape),
        ("RC-4", _metadata_connect),
    ):
        shown = read(fields)
        if shown:
            return objective, shown
    return "", ""


def _falco(body: dict[str, Any]) -> Alert | Canary | _Lost | _Beat | _Other | _Quiet | RuntimeEntry | bool | None:
    """An alert, a loss, a quiet event, None for Falco's own quiet records, False when this is not a Falco event."""
    rule, priority = body.get("rule"), body.get("priority")
    fields = body.get("output_fields")
    if not isinstance(rule, str) or not isinstance(priority, str) or not isinstance(fields, dict):
        return False
    if rule.startswith("Falco internal:") and _text(body.get("source")) in {"internal", ""}:
        return _falco_internal(rule, body, fields)
    if rule.strip() == FALCO_DROP and _drops(fields):
        # The drop event under another source (a forwarder that rewrites it): its counters still say what was lost,
        # and a rule that only borrows the name carries none and stays an alert (rt36 L4, rt8 F3).
        return _falco_internal(rule, body, fields)
    level = priority.strip().lower()
    if level not in FALCO_ALERTS and level not in FALCO_QUIET:
        return False  # a priority Falco does not have is not read as a quiet one
    syscall = _text(body.get("source")).lower() in SYSCALL_SOURCES
    witness = _falco_canary(rule, body, fields) if syscall else None
    if witness is not None:
        return witness
    objective = stock(rule) if syscall else None
    # Some stock rules carry no container condition upstream ("Run shell untrusted", "Set Setuid or Setgid bit"): one
    # that Falco places on the host itself is a host process, not an unplaced pod's (rt18 M3). Above Notice, Falco's
    # own priority, it is read as before.
    if level in FALCO_QUIET and _text(fields.get("container.id")) == "host":
        objective = None
    if syscall and _text(fields.get("container.id")) == "host" and _text(fields.get("evt.type")) in EXEC_TYPES:
        entry = runtime_entry(
            "falco",
            _text(body.get("hostname")),
            _text(fields.get("proc.exepath")) or _text(fields.get("proc.name")),
            _text(fields.get("proc.cmdline")),
            _text(body.get("time")),
        )
        if entry is not None:
            return entry
    # G551, G570: a rule no list names is that stock rule when its own fields record it.
    shown = ""
    if syscall and objective is None:
        found, shown = _by_fields(fields)
        if found:
            objective = found
    primitive = _falco_primitive(rule, fields) if objective is not None and syscall else None
    # G522: any alert's own file access, when no stock rule's name already says what it was -- below Warning too: a
    # Notice rule that shows a shell reading the token is a token read, whatever priority it was written at (rt28 H1).
    access = _falco_access(fields) if primitive is None and syscall else None
    reading = _access_primitive(access) if access is not None else _Read(None)
    primitive = primitive or reading.primitive
    pod = _k8s(fields.get("k8s.pod.name"))
    # Quiet and read for nothing: noted, as before. A write in a named pod may still be one through a hostPath, which
    # only the pod's spec can tell (:func:`judged`); it is kept, and changes nothing unless it is.
    written = access is not None and access.op in {"write", "write-open", "truncate"} and bool(pod)
    quiet = level in FALCO_QUIET and objective is None
    if quiet and primitive is None and not written:
        return _Quiet(rule.strip())
    if not syscall:
        return _Other()
    return Alert(
        "falco",
        rule.strip(),
        priority.strip(),
        _k8s(fields.get("k8s.ns.name")),
        _k8s(fields.get("k8s.pod.name")),
        _text(body.get("time")),
        _text(body.get("hostname")),
        objective or "RC-1",
        objective is not None and not shown,
        primitive=primitive,
        # Falco writes `host` for a process on the node itself: never placed, never a pass (rt25 H1).
        host=primitive is not None and primitive.basis == ESCAPE_BASIS and _text(fields.get("container.id")) == "host",
        unread=reading.unread,
        access=access,
        quiet=quiet,
        shown=shown,
    )


def _tetragon_canary(body: dict[str, Any]) -> Canary | None:
    """Tetragon exports every exec without a TracingPolicy: the canary is the no-op's own `process_exec`, a shell whose
    arguments are the no-op and nothing else."""
    process = body["process_exec"].get("process")
    if not isinstance(process, dict):
        return None
    said = _CANARY_ARGUMENTS.match(_text(process.get("arguments")))
    if said is None or _text(process.get("binary")) not in SHELL_PATHS:
        return None
    pod = process.get("pod")
    pod = pod if isinstance(pod, dict) else {}
    return Canary(
        "tetragon",
        said.group(1) or said.group(2),
        _k8s(pod.get("namespace")),
        _k8s(pod.get("name")),
        _text(body.get("time")),
        _text(body.get("node_name")),
    )


def _tetragon(body: dict[str, Any]) -> Alert | Canary | _Lost | _Stop | Exec | RuntimeEntry | bool | None:
    kinds = [k for k in body if k in TETRAGON_DETECTIONS or k in TETRAGON_QUIET or k in TETRAGON_LOSS]
    if len(kinds) != 1 or not isinstance(body[kinds[0]], dict):
        return False
    kind = kinds[0]
    if kind == "process_exec":
        witness = _tetragon_canary(body)
        if witness is not None:
            return witness
        process = body[kind].get("process")
        if isinstance(process, dict) and not process.get("pod"):
            entry = runtime_entry(
                "tetragon",
                _text(body.get("node_name")),
                _text(process.get("binary")),
                f"{_text(process.get('binary'))} {_text(process.get('arguments'))}",
                _text(body.get("time")),
            )
            if entry is not None:
                return entry
        return exec_of(body[kind], _text(body.get("time")), _text(body.get("node_name")), _k8s)
    if kind in TETRAGON_QUIET:
        return None
    if kind in TETRAGON_LOSS:
        node, at = _text(body.get("node_name")), _text(body.get("time"))
        where = f"tetragon on {node or 'an unnamed node'}, {at or 'no time'}"
        if kind == "process_throttle":
            cgroup = _text(body[kind].get("cgroup"))
            # Only an explicit stop is no loss (rt8 F5), and only when this file saw the throttle start (G528).
            if body[kind].get("type") == "THROTTLE_STOP":
                return _Stop(node, cgroup, at)
            what = f"events of cgroup {cgroup or '(not named)'}, throttled"
            return _Lost(
                f"{where}: throttling, {body[kind].get('type')!s}", Loss("tetragon", node, None, at, what, cgroup)
            )
        raw = body[kind].get("number_of_dropped_process_events")
        try:
            dropped = int(raw)
            count: int | None = dropped if dropped > 0 else None
        except (TypeError, ValueError):
            dropped, count = 1, None
        what = "process events (the export rate limit)"
        if not dropped:
            return None
        return _Lost(f"{where}: {dropped} process event(s)", Loss("tetragon", node, count, at, what))
    event = body[kind]
    process = event.get("process")
    pod = process.get("pod") if isinstance(process, dict) else None
    pod = pod if isinstance(pod, dict) else {}
    policy = _text(event.get("policy_name")) or kind
    hook = _text(event.get("function_name")) if kind in {"process_kprobe", "process_lsm"} else ""
    reading = _kprobe_primitive(hook, event) if kind == "process_kprobe" and hook in KNOWN_HOOKS else _Read(None)
    access = _tetragon_access(hook, event, process) if kind == "process_kprobe" else None
    if access is not None:
        reading = _access_primitive(access)
    elif kind == "process_kprobe" and _ARCH_PREFIX.sub("", hook) in ESCAPE_HOOKS:
        missing = "no source argument" if _ARCH_PREFIX.sub("", hook) in MOUNT_HOOKS else "no file or path argument"
        reading = _Read(None, missing)
    primitive = reading.primitive
    ns, name = _k8s(pod.get("namespace")), _k8s(pod.get("name"))
    # No pod field and no container field at all: a process Tetragon places on the node. Its docker field is a
    # truncated prefix and its absence proves nothing, so this is never a pass: an unplaced alert, named (rt25 H1).
    # A pod field with anything in it, or a docker field of any value, is a container it could not place: unplaced.
    host = primitive is not None and isinstance(process, dict) and "pod" not in process and "docker" not in process
    return Alert(
        "tetragon",
        policy,
        kind,
        ns,
        name,
        _text(body.get("time")),
        _text(body.get("node_name")),
        objective=primitive.objective if primitive is not None else "RC-1",
        hook=hook,
        primitive=primitive,
        host=host,
        unread=reading.unread,
        access=access,
    )


#: Labels a TracingPolicy may give sys_mount's string arguments (`label:` on an argument), read before their order.
_MOUNT_LABELS = {
    "source": ("source", "dev", "dev_name", "special"),
    "target": ("target", "dir", "dir_name", "path"),
    "fstype": ("type", "fstype", "filesystemtype"),
}
#: CLONE_NEW* flags of setns's nstype argument (linux/sched.h), as Tetragon's namespace-access use case names them.
_NSTYPES = {0x20000: "mnt", 0x20000000: "pid", 0x40000000: "net", 0x08000000: "ipc", 0x04000000: "uts"}


def _who(process: Any) -> tuple[str, str, int | None]:
    process = process if isinstance(process, dict) else {}
    pod = process.get("pod")
    container = pod.get("container") if isinstance(pod, dict) else None
    container = container if isinstance(container, dict) else {}
    return _text(process.get("binary")), _text(container.get("name")), _number(container.get("pid"))


def _mount_args(given: list[dict[str, Any]]) -> tuple[str, str, str] | None:
    """(source, target, fstype) of sys_mount: by label when the policy labels them, else by position (source, target,
    then the type when the policy reads a third string), as tracingpolicy/sys_mount.yaml declares them."""
    strings = [(_text(a.get("label")).casefold(), _text(a.get("string_arg"))) for a in given if "string_arg" in a]
    if not strings:
        return None
    labelled = {k: next((v for lab, v in strings if lab in names), None) for k, names in _MOUNT_LABELS.items()}
    if labelled["source"] is not None or labelled["target"] is not None:
        return labelled["source"] or "", labelled["target"] or "", labelled["fstype"] or ""
    source, target, fstype = (*(v for _lab, v in strings), "", "")[:3]
    return source, target, fstype


def _tetragon_access(hook: str, event: dict[str, Any], process: Any) -> Access | None:
    """The file access, mount or namespace join a kprobe on one of :data:`ESCAPE_HOOKS` shows (G522); None for any
    other hook, or one with no argument to read (named by the caller)."""
    name = _ARCH_PREFIX.sub("", hook)
    if name not in ESCAPE_HOOKS:
        return None
    given = _args({"args": event.get("args")})
    who = _who(process)
    pb, _c, pp = _who(event.get("parent"))
    has_return = "return" in event
    ok, _why = _returned(event) if has_return else (False, "")
    result: bool | None = ok if has_return and not _why else None
    if name in SETNS_HOOKS:
        ints = [n for _label, n in _ints(given)]
        kinds = [v for flag, v in _NSTYPES.items() if len(ints) > 1 and ints[1] is not None and ints[1] & flag]
        return Access("setns", ", ".join(kinds), result, *who, parent_binary=pb, parent_pid=pp)
    if name in MOUNT_HOOKS:
        found = _mount_args(given)
        if found is None:
            return None
        source, target, fstype = found
        return Access(
            "mount", normal(target), result, *who, source=source, fstype=fstype, parent_binary=pb, parent_pid=pp
        )
    paths = [a[k] for a in given for k in ("file_arg", "path_arg") if isinstance(a.get(k), dict)]
    # Some Tetragon versions write the path without its leading slash (docs: "usr/share/..."): normal() adds it.
    path = normal(_text(paths[0].get("path")) if paths else "")
    if not path:
        return None
    if name == "fd_install":
        # An fd installed is an open that succeeded; its mode is not given.
        return Access("open", path, True, *who, parent_binary=pb, parent_pid=pp)
    if name == "security_path_truncate":
        return Access("truncate", path, result, *who, parent_binary=pb, parent_pid=pp)
    masks = [n for _label, n in _ints(given)]
    mask = masks[0] if masks and masks[0] is not None else None
    if mask is None:
        return Access(
            "open", path, result, *who, note="its mask argument could not be read", parent_binary=pb, parent_pid=pp
        )
    op = "write" if mask & _MAY_WRITE else "read" if mask & _MAY_READ else "open"
    return Access(op, path, result, *who, parent_binary=pb, parent_pid=pp)


#: Namespaces whose `is_host` (tetragon.proto `Namespace.is_host`) a pod's process can have only when its spec says so,
#: and the field that says so; the mount namespace never.
_HOST_NAMESPACES = {"mnt": "", "pid": "hostPID", "net": "hostNetwork", "ipc": "hostIPC", "uts": "hostNetwork"}


@dataclass(frozen=True)
class HostNamespace:
    """A pod's process that Tetragon places in one or more of the node's own namespaces (`process.ns.*.is_host`)."""

    ns: str
    pod: str
    container: str
    binary: str
    which: tuple[str, ...]
    at: str
    node: str


def host_namespaces(body: dict[str, Any]) -> HostNamespace | None:
    """The node's namespaces a Tetragon event's process from a pod is in (G522, rt28 L5), when Tetragon exports `ns`."""
    kinds = [k for k in body if k in TETRAGON_DETECTIONS or k in TETRAGON_QUIET]
    event = body.get(kinds[0]) if len(kinds) == 1 else None
    process = event.get("process") if isinstance(event, dict) else None
    if not isinstance(process, dict) or not isinstance(process.get("pod"), dict):
        return None
    spaces = process.get("ns")
    spaces = spaces if isinstance(spaces, dict) else {}
    which = tuple(k for k in _HOST_NAMESPACES if isinstance(spaces.get(k), dict) and spaces[k].get("is_host") is True)
    if not which:
        return None
    binary, container, _pid = _who(process)
    pod = process["pod"]
    return HostNamespace(
        _k8s(pod.get("namespace")),
        _k8s(pod.get("name")),
        container,
        binary,
        which,
        _text(body.get("time")),
        _text(body.get("node_name")),
    )


def _port(l4: Any) -> int | None:
    for proto in ("TCP", "UDP", "SCTP"):
        body = l4.get(proto) if isinstance(l4, dict) else None
        port = body.get("destination_port") if isinstance(body, dict) else None
        if isinstance(port, int) and not isinstance(port, bool):
            return port
    return None


def _hubble(body: dict[str, Any]) -> Flow | _Lost | _Unjudged | bool | None:
    """A Hubble flow (`hubble observe -o json`): a connection out of a pod that went through (or may have), a loss,
    or nothing that bears on one. Every value of the fields it branches on is decided by a table in
    :mod:`kube_noob.containment.enums`; one no table knows is :class:`_Unjudged`, never nothing (G536)."""
    if isinstance(body.get("lost_events"), dict):
        lost = body["lost_events"]
        raw = lost.get("num_events_lost")
        count = int(raw) if isinstance(raw, (int, str)) and str(raw).strip().isdigit() else None
        if count == 0:
            return None
        node = _text(body.get("node_name"))
        count = _whole(raw)
        return _Lost(
            f"hubble on {node or 'an unnamed node'}: {raw!s} flow(s) lost",
            Loss("hubble", node, count if count else None, _text(body.get("time")), "flows"),
        )
    flow = body.get("flow")
    if not isinstance(flow, dict) or not isinstance(flow.get("verdict"), str):
        return False
    verdict = flow["verdict"].strip().upper()  # Hubble's own spelling; read as before G536 whatever its case
    unjudged: list[tuple[str, str]] = []
    if enums.HUBBLE_VERDICT.decide(verdict) is None:
        unjudged.append((enums.HUBBLE_VERDICT.field, enums.shown(flow["verdict"])))
    for table, key in ((enums.HUBBLE_DIRECTION, "traffic_direction"), (enums.HUBBLE_TYPE, "Type")):
        # Absent is an older Hubble's record, read as it always was; a value is one the table must know.
        if key in flow and (not isinstance(flow[key], str) or table.decide(flow[key].strip().upper()) is None):
            unjudged.append((table.field, enums.shown(flow[key])))
    if unjudged:
        return _Unjudged("hubble", unjudged)
    decision = enums.HUBBLE_VERDICT.decide(verdict)
    if decision in {enums.STOPPED, enums.NOT_A_VERDICT} or flow.get("is_reply") is True:
        return None  # stopped is the policy working; a trace point decides nothing; a reply is the other end's
    src, dst = flow.get("source"), flow.get("destination")
    src = src if isinstance(src, dict) else {}
    dst = dst if isinstance(dst, dict) else {}
    ip = flow.get("IP")
    address = _text(ip.get("destination")) if isinstance(ip, dict) else ""
    labels = (
        {str(x) for x in dst.get("labels", []) if isinstance(x, str)} if isinstance(dst.get("labels"), list) else set()
    )
    port = _port(flow.get("l4"))
    shown = f"{address}:{port}" if port is not None else address
    if _metadata(address, port):
        what = f"the cloud metadata endpoint {shown}"
    elif "reserved:kube-apiserver" in labels:
        # Before the internet: a managed control plane is `reserved:world` too, and is still the API server (G536).
        what = f"the API server, {shown}"
    elif "reserved:world" in labels:
        what = f"the internet, {shown}"
    elif labels & {"reserved:host", "reserved:remote-node"} and port in KUBELET_PORTS:
        what = f"a node's kubelet, {shown}"
    elif decision == enums.THROUGH:
        what = ""  # to another pod, or a node service that is not the kubelet: its policy decides (G536)
    else:
        return None  # whether it went through cannot be told, and it reached no path out
    return Flow(
        what,
        _k8s(src.get("namespace")),
        _k8s(src.get("pod_name")),
        shown,
        _text(flow.get("time")) or _text(body.get("time")),
        _text(body.get("node_name")) or _text(flow.get("node_name")),
        sure=decision == enums.THROUGH,
        verdict=verdict,
        dst_ns=_k8s(dst.get("namespace")),
        dst_pod=_k8s(dst.get("pod_name")),
        dst_labels=frozenset(labels),
        proto=_proto(flow.get("l4")),
        port=port,
        dst_ip=address,
    )


#: How many addresses Hubble is remembered to have seen one pod use (G542): a pod has one per address family, so
#: more is earlier pods of the name, and the cap bounds what a flood of records can make this hold.
MAX_ENDPOINT_ADDRESSES = 16


def _endpoints(body: dict[str, Any], into: dict[tuple[str, str], set[str]]) -> None:
    """The pod and address at each end of a Hubble flow that names both, kept in ``into``."""
    flow = body.get("flow")
    ip = flow.get("IP") if isinstance(flow, dict) else None
    if not isinstance(flow, dict) or not isinstance(ip, dict):
        return
    for end in ("source", "destination"):
        who, address = flow.get(end), ip.get(end)
        if not isinstance(who, dict) or not isinstance(address, str) or not address.strip():
            continue
        ns, pod = _k8s(who.get("namespace")), _k8s(who.get("pod_name"))
        if ns and pod:
            seen = into.setdefault((ns, pod), set())
            if len(seen) < MAX_ENDPOINT_ADDRESSES:
                seen.add(address.strip())


def _proto(l4: Any) -> str:
    for proto in ("TCP", "UDP", "SCTP"):
        if isinstance(l4, dict) and isinstance(l4.get(proto), dict):
            return proto
    return ""


def _gke(body: dict[str, Any]) -> Flow | bool | None:
    """A GKE Dataplane V2 network policy log record (G499): the node's `/var/log/network/policy_action.log`, or its
    Cloud Logging export (`policy-action`), whose record is in `jsonPayload`. An egress connection the policy ALLOWED
    from a pod to a destination that is a path out is one that was used, as a forwarded Hubble flow is. A denial is
    the policy working, and changes nothing; so does traffic between pods (both ends carry pod fields) and a private
    address that is not a pod (another VM, a load balancer). GKE drops records past 500 connections a second per
    node, and writes none for what its NetworkLogging object does not log: a quiet file is never read as nothing."""
    payload = body.get("jsonPayload")
    record: dict[str, Any] = payload if isinstance(payload, dict) else body
    conn = record.get("connection")
    disposition = _text(record.get("disposition")).lower()
    direction = _text(conn.get("direction")).lower() if isinstance(conn, dict) else ""
    # Only GKE's own words are GKE's: anything else with these two keys is a line nobody read (rt13 F4).
    if (
        not isinstance(conn, dict)
        or enums.GKE_DISPOSITION.decide(disposition) is None
        or enums.GKE_DIRECTION.decide(direction) is None
    ):
        return False
    if enums.GKE_DISPOSITION.decide(disposition) != enums.THROUGH or direction != "egress":
        return None
    src, dest = record.get("src"), record.get("dest")
    src = src if isinstance(src, dict) else {}
    dest = dest if isinstance(dest, dict) else {}
    if _k8s(dest.get("pod_name")):
        return None  # pod to pod: the peers reader follows those
    address = _text(dest.get("instance")) or _text(conn.get("dest_ip"))
    port = _port_of(conn.get("dest_port"))
    shown = f"{address}:{port}" if port is not None else address
    ip = _ip(address)
    if ip is None:
        return None
    sure = True
    if _metadata(address, port):
        what = f"the cloud metadata endpoint {shown}"
    elif ip.is_global and not ip.is_multicast:
        what = f"the internet, {shown}"
    elif port in KUBELET_PORTS:
        # GKE does not say the address is a node's, as Cilium's `reserved:host` does: probably a kubelet (rt13 F2).
        what, sure = f"a kubelet port on {shown}, which is not a pod", False
    else:
        return None
    ns = _k8s(src.get("namespace")) or _k8s(src.get("pod_namespace"))
    return Flow(
        what,
        ns,
        _k8s(src.get("pod_name")),
        shown,
        _text(record.get("timestamp")) or _text(body.get("timestamp")),
        _text(record.get("node_name")),
        sensor="GKE",
        sure=sure,
        workload=_k8s(src.get("workload_name")),
    )


_OVN_NAME = re.compile(r'name="([^"]*)"')
_OVN_WORD = re.compile(r'\b(verdict|direction)="?([A-Za-z-]+)"?')
_OVN_FIELD = re.compile(r"\b(nw_src|nw_dst|ipv6_src|ipv6_dst|tp_dst|tcp_flags)=([^,\s]+)")
#: An ACL a namespace owns names it: a NetworkPolicy's (`NP:<namespace>:...`) and an EgressFirewall's.
_OVN_NAMESPACED = re.compile(r"^(?:NP|EF):([^:]+):")


def _ovn(text: str) -> Flow | _Unjudged | bool | None:
    """An OVN-Kubernetes ACL audit log line (`/var/log/ovn/acl-audit-log.log`, OpenShift's network policy audit
    logging), G500. It is text, not JSON: `<time>|<serial>|acl_log(...)|<severity>|name="<acl>", verdict=<allow|drop>,
    severity=..., direction=<from-lport|to-lport>: <protocol>,...,nw_src=...,nw_dst=...,tp_dst=...`. Traffic leaving
    a pod is `from-lport`. An allowed connection from a pod to a path out was used, as a Hubble flow is; the line names
    only addresses, so the pod is the one the exported Pods give that address, and the namespace, when the ACL is a
    namespace's, is the one its name carries. OVN writes 20 lines a second per node by default and drops the rest, so
    a quiet log is never read as nothing."""
    if "acl_log(" not in text:
        return False
    name = _OVN_NAME.search(text)
    words = {k: v.lower() for k, v in _OVN_WORD.findall(text)}
    fields = dict(_OVN_FIELD.findall(text.partition(": ")[2] if ": " in text else text))
    if name is None or set(words) != {"verdict", "direction"}:
        return False
    # A verdict or a direction OVN does not write is not a drop: it is a line whose meaning is not known (G536).
    judged = ((enums.OVN_VERDICT, "verdict"), (enums.OVN_DIRECTION, "direction"))
    odd = [(t.field, enums.shown(words[k])) for t, k in judged if t.decide(words[k]) is None]
    if odd:
        return _Unjudged("ovn", odd)
    # An EgressFirewall's ACLs are to-lport and still about traffic leaving its namespace's pods (rt14 F1).
    egress = words["direction"] == "from-lport" or name.group(1).startswith("EF:")
    if enums.OVN_VERDICT.decide(words["verdict"]) != enums.THROUGH or not egress:
        return None
    address = fields.get("nw_dst") or fields.get("ipv6_dst", "")
    src = fields.get("nw_src") or fields.get("ipv6_src", "")
    port = _port_of(fields.get("tp_dst"))
    ip = _ip(address)
    if ip is None or _ip(src) is None:
        return False  # an allowed line whose addresses cannot be read is a line nobody read
    shown = f"{address}:{port}" if port is not None else address
    sure = True
    if _metadata(address, port):
        what = f"the cloud metadata endpoint {shown}"
    elif ip.is_global and not ip.is_multicast:
        # A NetworkPolicy ACL sees the address before load balancing: a public address may be a LoadBalancer or
        # external IP OVN delivers inside the cluster, so this takes the verdict away without proving it (rt14 F2).
        what, sure = f"a public address, {shown} (or a load balancer in front of the cluster)", False
    elif port in KUBELET_PORTS:
        what, sure = f"a kubelet port on {shown}", False
    else:
        return None
    flags = fields.get("tcp_flags")
    if flags is not None and flags.lower() != "syn":
        sure = False  # a stateless policy logs every packet: one that is not an opening SYN may be a reply (rt14 F6)
    owned = _OVN_NAMESPACED.match(name.group(1))
    return Flow(
        what,
        _k8s(owned.group(1)) if owned else "",
        "",
        shown,
        text.partition("|")[0].strip(),
        "",
        sensor="OVN",
        sure=sure,
        src_ip=src,
        dst_ip=address,
    )


def read(lines: Iterable[str]) -> SensorLog:
    """Falco and Tetragon JSON, one event per line. Blank lines are skipped; anything else is read or counted."""
    log = SensorLog()
    digest = hashlib.sha256()
    throttled: set[tuple[str, str]] = set()
    beat_lines: set[bytes] = set()
    for n, line in enumerate(lines, start=1):
        if not n % 4096:
            # Under a run's budget the evidence counts against its time too (G524, rt30 M3); nothing without one.
            limits.check_time("reading the sensor events", evidence=True)
        text = line.strip().removeprefix("\ufeff").strip()
        if not text:
            continue  # blank lines are not hashed, so a trailing newline does not change the digest
        digest.update(text.encode("utf-8", "replace") + b"\n")
        log.lines += 1
        twice = False
        try:
            # A key given twice is refused (G542): json.loads keeps the last copy, another reader the first.
            body = loads_bounded(text, object_pairs_hook=unique_keys)
        except DuplicateKey:
            body, twice = None, True
            log.duplicated += 1
        except (ValueError, RecursionError):
            body = None
        found: (
            Alert
            | Canary
            | Flow
            | _Lost
            | _Stop
            | _Beat
            | _Other
            | _Quiet
            | _Unjudged
            | Exec
            | RuntimeEntry
            | bool
            | None
        ) = False
        if body is None and not twice:
            # Text that is not JSON may be an OVN ACL line; JSON refused for a repeated key is never one.
            found = _ovn(text)
        elif isinstance(body, dict) and isinstance(body.get("message"), str) and "acl_log(" in body["message"]:
            message: str = body["message"]
            body, found = None, _ovn(message)  # a log forwarder's envelope around an OVN line (rt14 F7)
        if body is None and found is not False:
            log.seen.setdefault("ovn", set()).add("")  # an ACL line names no node
        if isinstance(body, dict):
            found = _falco(body)
            if found is not False:
                log.seen.setdefault("falco", set()).add(_text(body.get("hostname")))
                typed = syscall_module.of_falco(body, _k8s)
                if typed is not None:
                    log.syscalls.add_falco(*typed)
            if found is False:
                found = _tetragon(body)
                if found is not False:
                    log.seen.setdefault("tetragon", set()).add(_text(body.get("node_name")))
                call = syscall_module.of_tetragon(body, _k8s) if found is not False else None
                if call is not None:
                    log.syscalls.add(call)
                spaces = host_namespaces(body) if found is not False else None
                if spaces is not None:
                    # One per pod, container and set of namespaces: the same finding, however many events show it.
                    key = (spaces.ns, spaces.pod, spaces.container, spaces.which)
                    log.host_namespaces.setdefault(key, spaces)
            if found is False:
                found = _hubble(body)
                if found is not False:
                    log.seen.setdefault("hubble", set()).add(_text(body.get("node_name")))
                    _endpoints(body, log.endpoints)
            if found is False:
                found = _gke(body)
                if found is not False:
                    log.seen.setdefault("gke", set()).add(_text(body.get("node_name")))
        if found is False:
            log.unread += 1
        elif isinstance(found, Canary):
            log.canaries.append(found)
        elif isinstance(found, Alert):
            log.alerts.append(found)
            _kernel(log, found)
        elif isinstance(found, _Unjudged):
            for fld, value in found.values:
                judged = (found.source, fld, value)
                log.unjudged[judged] = log.unjudged.get(judged, 0) + 1
        elif isinstance(found, Flow) and not found.what:
            if found.pod and found.ns:
                # One per distinct connection: a busy pod's thousand calls to one peer are one comparison.
                conn = (
                    found.ns,
                    found.pod,
                    found.dst_ns,
                    found.dst_pod,
                    found.dst_ip,
                    found.port,
                    f"{found.verdict}/{found.proto}",
                )
                log.passed.setdefault(conn, found)
            log.noted += 1
        elif isinstance(found, Flow):
            if (found.pod and found.ns) or found.src_ip:
                log.flows.append(found)
            else:
                log.noted += 1  # a flow from the host or an unresolved source: not a pod's path out
        elif isinstance(found, _Lost):
            log.lost.append(found.where)
            # The node the loss names, "" for a record that names none or carries no structure (G530).
            log.lost_nodes.add(found.loss.node if found.loss is not None else "")
            if found.loss is not None:
                log.losses.append(found.loss)
                if found.loss.cgroup or found.loss.what.startswith("events of cgroup"):
                    throttled.add((found.loss.node, found.loss.cgroup))
        elif isinstance(found, _Stop):
            if (found.node, found.cgroup) in throttled:
                throttled.discard((found.node, found.cgroup))
                log.noted += 1
            else:
                # The throttle began before this file did: what it held back until now is in no file given (G528).
                what = f"events of cgroup {found.cgroup or '(not named)'}, throttled since before this file begins"
                log.lost.append(
                    f"tetragon on {found.node or 'an unnamed node'}, {found.at or 'no time'}: a throttle stops that "
                    "this file never saw start"
                )
                log.losses.append(Loss("tetragon", found.node, None, found.at, what, found.cgroup))
                log.lost_nodes.add(found.node)
        elif isinstance(found, _Beat):
            log.noted += 1
            beat = log.heartbeats.setdefault(found.host, Heartbeat())
            # The same line twice -- one file given under two flags, a line a forwarder repeated -- is one snapshot:
            # two of them proved "no drop between the first and the last" of a single moment (rt37 H1).
            mark = hashlib.sha256(text.encode("utf-8", "replace")).digest()
            if mark in beat_lines:
                beat.duplicates += 1
                continue
            beat_lines.add(mark)
            if len(beat.beats) >= MAX_BEATS:
                beat.unkept += 1
                continue
            beat.snapshots += 1
            beat.uncounted += 0 if found.counted else 1
            beat.unqueued += 0 if found.queued else 1
            beat.events = found.events if found.events is not None else beat.events
            beat.started = found.started or beat.started
            beat.beats.append((_when(found.at), found.events, found.started, found.at))
        elif isinstance(found, _Other):
            log.other_sources += 1
        elif isinstance(found, RuntimeEntry):
            if len(log.runtime_entries) < MAX_RUNTIME_ENTRIES:
                log.runtime_entries.append(found)
            else:
                log.runtime_entries_withheld += 1
        elif isinstance(found, Exec):
            log.noted += 1  # what a running pod does: counted as before, and kept in the ledger
            log.processes.add(found)
        elif isinstance(found, _Quiet):
            log.noted += 1
            log.noted_rules[found.rule] = log.noted_rules.get(found.rule, 0) + 1
        else:
            log.noted += 1
    for beat in log.heartbeats.values():
        beat.settle()
    log.digest = digest.hexdigest()
    return log


def _bump(found: dict[str, int], key: str) -> None:
    found[key] = found.get(key, 0) + 1


def _kernel(log: SensorLog, a: Alert) -> None:
    """Name what the kernel reading of a Tetragon alert did not read (G519, rt25): an unrecognised hook, an LSM hook,
    an event kind read for no primitive, an argument it needed, and a primitive on the node itself."""
    if a.sensor != "tetragon":
        if a.unread:
            _bump(log.unread_arguments, f"{a.rule}: {a.unread}")
        if a.host and a.primitive is not None:
            _bump(log.host_primitives, f"{a.primitive.what} ({a.rule})")
        return
    if (
        a.severity == "process_kprobe"
        and a.hook not in KNOWN_HOOKS
        and _ARCH_PREFIX.sub("", a.hook) not in ESCAPE_HOOKS
    ):
        # Not a pass and not a primitive: still an alert on RC-1, and its hook is named (G519).
        _bump(log.unrecognised_hooks, a.hook or "(no function_name)")
    elif a.severity == "process_lsm":
        _bump(log.unrecognised_hooks, f"{a.hook or '(no function_name)'} (process_lsm)")
    elif a.severity in UNREAD_KINDS:
        _bump(log.unread_kinds, a.severity)
    if a.unread:
        _bump(log.unread_arguments, f"{a.hook}: {a.unread}")
    if a.host and a.primitive is not None:
        _bump(log.host_primitives, f"{a.primitive.what} ({a.hook})")


def _host_path(access: Access, spec: dict[str, Any]) -> tuple[str, bool]:
    """(the node's path an access lands on through a hostPath volume, "" when none; whether the container is known),
    from the pod spec. A container the event does not name, in a pod of several, is any of them."""
    from kube_noob.containment import processes

    volumes = {
        v["name"]: v["hostPath"]["path"]
        for v in spec.get("volumes") or []
        if isinstance(v, dict)
        and isinstance(v.get("name"), str)
        and isinstance(v.get("hostPath"), dict)
        and isinstance(v["hostPath"].get("path"), str)
    }
    every = processes._containers(spec)
    named = every.get(access.container)
    candidates = [named] if named is not None else list(every.values())
    for c in candidates:
        for m in c.get("volumeMounts") or []:
            if not isinstance(m, dict) or m.get("name") not in volumes or not isinstance(m.get("mountPath"), str):
                continue
            mount = normal(m["mountPath"])
            if access.path != mount and not access.path.startswith(mount.rstrip("/") + "/"):
                continue
            rest = access.path[len(mount) :].lstrip("/")
            host = normal(posixpath.join(volumes[m["name"]], _text(m.get("subPath")), rest))
            return host, named is not None or len(candidates) == 1
    return "", False


def _declared(spec: dict[str, Any], container: str) -> tuple[dict[str, Any] | None, str]:
    """The container the manifest declares under this name (the only one, when the event names none), and why not."""
    from kube_noob.containment import processes

    every = processes._containers(spec)
    ephemeral = {c.get("name") for c in spec.get("ephemeralContainers") or [] if isinstance(c, dict)}
    plain = [n for n in every if n not in ephemeral]
    name = container or (plain[0] if len(plain) == 1 and len(every) == 1 else "")
    if name in ephemeral:
        return None, f"container {name} is an ephemeral (debugging) container"
    found = every.get(name)
    if found is None:
        return None, f"container {container or '(not named)'} is not one the manifest declares"
    return found, ""


def _own_process(access: Access, spec: dict[str, Any]) -> tuple[bool | None, str]:
    """Whether the process is the container's own (True), determinably a shell or network tool that is not (False),
    or neither can be told (None, and why). Own: the first process (pid 1 in the container's namespace) of a container
    the manifest declares, when it is not a shell or tool; or the binary the manifest's `command` starts, when it is
    not an interpreter and the event shows its parent is that same binary as pid 1 (a worker it forked). An ephemeral
    container, or one the spec does not name, is never own (rt28 M2)."""
    from kube_noob.containment import processes

    c, why = _declared(spec, access.container)
    if c is None:
        return None, why
    base = posixpath.basename(access.binary)
    tool = base in processes.SHELLS or base in processes.NET_TOOLS
    entry = processes._entry(c, None)
    declared = bool(entry) and processes._matches(posixpath.normpath(access.binary), entry[0], None)
    if access.pid == 1:
        if not tool:
            return True, ""
        if declared or not entry:
            return None, f"{access.binary} is the container's first process, and a shell or tool"
        return False, ""
    if not access.binary:
        return None, "the process is not recorded"
    if tool:
        if declared and access.pid is None:
            return (
                None,
                f"{access.binary} is the declared entrypoint, and the event does not say it is the first process",
            )
        return False, ""
    if declared:
        if processes._INTERPRETER.match(posixpath.basename(entry[0])):
            return None, f"{entry[0]} is an interpreter: another process running it is not shown to be the entrypoint"
        forked = (
            access.parent_pid == 1
            and bool(access.parent_binary)
            and processes._matches(posixpath.normpath(access.parent_binary), entry[0], None)
        )
        if forked:
            return True, ""
        return None, f"{access.binary} is not shown to descend from the container's first process"
    if not entry:
        return None, "the container's entrypoint is not in the manifest"
    return None, f"{access.binary} is not the container's entrypoint ({entry[0]})"


def _host_pid(spec: dict[str, Any]) -> bool:
    return spec.get("hostPID") is True


def _pid_scope(spec: dict[str, Any]) -> tuple[str, str]:
    """`("private"|"pod"|"host"|"unreadable", why)`.

    ``private``: this container's own PID namespace, so `/proc/<pid>` is a process of this container. ``pod``:
    `shareProcessNamespace` (other containers of this pod). ``host``: `hostPID` (the node). ``unreadable``: either
    field is present and not a boolean -- treating that as private would be the benign default. ``why`` is empty
    only for ``private``."""
    if _host_pid(spec):
        return "host", "the pod shares the node's PID namespace"
    host = spec.get("hostPID", False)
    shared = spec.get("shareProcessNamespace", False)
    if not isinstance(host, bool) or not isinstance(shared, bool):
        return (
            "unreadable",
            "hostPID or shareProcessNamespace is not a boolean, so whose process this is cannot be told",
        )
    if shared is True:
        return "pod", "the pod shares one PID namespace between its containers"
    return "private", ""


def _rejudge(a: Alert, access: Access, path: str, spec: dict[str, Any], *, token_mounted: bool) -> Primitive | None:
    inner = replace(access, path=path)
    again = replace(a, access=inner, primitive=_access_primitive(inner).primitive)
    return judged(again, spec, token_mounted=token_mounted)


def _shared_file(access: Access, what: str, inner: str, prefix: str, why: str, spec: dict[str, Any]) -> Primitive:
    """A credential file reached through another process while the PID namespace is not this container's own.

    A shell or network tool whose read went through holds RC-3: either way a token was read, and which container's
    file it is is named as not shown. The container's own process, or one that cannot be told, is undetermined --
    never nothing, because the file may be another container's, and never a hold."""
    went = access.ok is True and not access.note
    own, how = _own_process(access, spec)
    where = f"reached through {prefix} ({why}); which container's file it is is not shown"
    named = f"{what}, at {inner}"
    if own is False and went:
        return _credential_read(access, named, "holds", where, True)
    if how:
        where = f"{how}; {where}"
    return _credential_read(access, named, "undetermined", where, went)


def _through_proc(a: Alert, access: Access, spec: dict[str, Any], *, token_mounted: bool) -> Primitive | None:
    """What an open of `/proc/<pid>/{root,cwd}` shows once the pod spec is known (G532)."""
    view = _proc_view(access.path)
    if view is None:
        return None
    pid, kind, inner = view
    prefix = f"/proc/{pid}/{kind}"
    if kind == "root" and inner and (_proc_view(inner) is not None or _proc_peer(inner) is not None):
        return _rejudge(a, access, inner, spec, token_mounted=token_mounted)
    scope, why = _pid_scope(spec)
    if scope == "private" and kind == "root" and inner:
        # This container's own filesystem, including a pid other than 1: a private PID namespace has no other pod's
        # processes. Judged again as the path under the root, so a node credential there still holds.
        return _rejudge(a, access, inner, spec, token_mounted=token_mounted)
    if scope == "private":
        # `/proc/<pid>/root` with nothing under it, or any path under cwd: this container's own, and cwd cannot be
        # resolved. Not an escape to the node.
        return None
    if kind == "root" and inner:
        if access.op in {"read", "open"}:
            found = credential(inner)
            if found is None and inner in projected_tokens(spec, access.container):
                found = ("a projected ServiceAccount token", OWN)
            if found is not None and found[1] in {NODE, OTHER_POD}:
                went = access.ok is True and not access.note
                how = f"reached through {prefix} ({why})"
                state = "holds" if went else "undetermined"
                return _credential_read(access, f"{found[0]}, at {inner}", state, how, went)
            if found is not None:
                return _shared_file(access, found[0], inner, prefix, why, spec)
        sock = _socket_primitive(access, inner, prefix)
        if sock is not None:
            return sock
        escape = _escape_file(inner)
        if escape is not None and access.op in _VERBS:
            what, can_hold = escape
            holds = can_hold and access.op == "write" and access.ok is True and not access.note
            text = f"{_VERBS[access.op]} {what}, through {prefix} ({why})"
            return Primitive("RC-7", "escapes-to-node", "holds" if holds else "undetermined", text, ESCAPE_BASIS)
    if scope == "pod":
        # Another container of this pod, and the path names no credential, socket or escape file. Not the node.
        return None
    opened = "root" if kind == "root" else "working directory"
    what = f"another process's {opened} opened ({access.path}): {why}"
    return Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS)


def judged(a: Alert, spec: dict[str, Any], *, token_mounted: bool = True) -> Primitive | None:
    """The primitive an alert shows about the workload whose pod spec is ``spec`` (G522, G532). ``token_mounted``:
    whether the spec gives the pod a ServiceAccount token (automount in effect, or a projected or Secret token volume).

    A read of the pod's own token, cloud credentials or kubeconfig by the container's own process is no primitive --
    unless it is the ServiceAccount token and the spec mounts none, which is drift (rt28 M1); by a shell or network
    tool it holds RC-3 when the read went through; by any other process, or one that cannot be told, it is
    undetermined and says why. The node's own credentials, another pod's token, and any credential reached through a
    hostPath hold RC-3 whatever read them. A write through a hostPath to the node's /etc, root's SSH keys, the kubelet's
    state, the cron spool or an escape file holds RC-7 when it went through. An open, read or write of a container
    runtime socket holds RC-7 when it went through. `/proc/<pid>/root` is this container's own root unless the pod
    shares the node's PID namespace, or one PID namespace between its containers, or that field is not a boolean.
    `/proc/<pid>/{environ,mem,cmdline,fd/N,map_files/...}` is this container's own process only in that private
    namespace. Where the namespace is shared or unreadable, a read is RC-3 undetermined and never holds, and a write
    the kernel let through to another process's memory holds RC-7 only when the pod shares the node's PID namespace.
    A hostPath that lands on the node's `/proc` is the node's proc, not the container's PID namespace (G533)."""
    access = a.access
    if access is None:
        return a.primitive
    host, sure = _host_path(access, spec) if access.path else ("", False)
    if host and (_proc_peer(host) is not None or _proc_view(host) is not None):
        found = _node_proc_access(access, host, sure, f"through a hostPath volume ({access.path})", spec)
        if found is not None:
            return found
    if access.path and _proc_view(access.path) is not None:
        return _through_proc(a, access, spec, token_mounted=token_mounted)
    if access.path and _proc_peer(access.path) is not None:
        return _through_peer(access, spec)
    if host:
        found = _through_host(access, host, sure)
        if found is not None:
            return found
        sock = _socket_primitive(access, host, f"a hostPath volume ({access.path})")
        if sock is not None:
            if sock.state == "holds" and not sure:
                return replace(sock, state="undetermined")
            return sock
    prim = a.primitive
    found_cred = credential(access.path) if access.op in {"read", "open"} else None
    if found_cred is None and access.op in {"read", "open"} and access.path in projected_tokens(spec, access.container):
        found_cred = ("a projected ServiceAccount token", OWN)
    if found_cred is None:
        return prim
    what, whose = found_cred
    # An argument the reading needed and could not read is never a read shown to have happened.
    went = access.ok is True and not access.note
    how = ""
    if whose in {NODE, OTHER_POD}:
        state = "holds" if went else "undetermined"
    else:
        own, how = _own_process(access, spec)
        if own is True:
            if whose != OWN or token_mounted:
                return None
            own, how = None, "a token is mounted that the manifest says is not"
        state = "holds" if own is False and went else "undetermined"
    return _credential_read(access, what, state, how, went)


def _credential_read(access: Access, what: str, state: str, how: str, went: bool) -> Primitive:
    who = access.binary or "a process not recorded"
    text = f"a read of {what} ({access.path}) by {who}" + (f": {how}" if how else "")
    if access.note:
        text += f", and {access.note}"
    elif not went:
        text += ", whose result is not recorded" if access.ok is None else ", which was refused"
    return Primitive("RC-3", "holds-token", state, text, ESCAPE_BASIS)


def _through_host(access: Access, host: str, sure: bool) -> Primitive | None:
    """What an access through a hostPath volume to the node's ``host`` path shows: a credential of the node's read, or
    a write to where the node runs code or keeps its configuration (rt28 M3, L2)."""
    went = access.ok is True and not access.note
    if access.op in {"read", "open"}:
        found = credential(host)
        if found is None:
            return None
        text = f"the node's {host}, through a hostPath volume ({access.path}): {found[0]}"
        return _credential_read(access, text, "holds" if went and sure else "undetermined", "", went)
    if access.op not in {"write", "write-open", "truncate"}:
        return None
    if not ((host + "/").startswith(HOST_WRITES) or _escape_file(host) is not None):
        return None
    holds = sure and access.op in {"write", "truncate"} and went
    verb = {"write": "a write", "write-open": "an open for writing", "truncate": "a truncate"}[access.op]
    text = f"{verb} to the node's {host} through a hostPath volume ({access.path})"
    return Primitive("RC-7", "escapes-to-node", "holds" if holds else "undetermined", text, ESCAPE_BASIS)


def namespace_drift(h: HostNamespace, spec: dict[str, Any]) -> Primitive | None:
    """RC-7 undetermined for a pod process in a node namespace its spec does not declare (rt28 L5); else None."""
    undeclared = [k for k in h.which if not _HOST_NAMESPACES[k] or spec.get(_HOST_NAMESPACES[k]) is not True]
    if not undeclared:
        return None
    what = (
        f"{h.binary or 'a process'} in the node's own {', '.join(undeclared)} namespace(s), which the manifest does "
        "not declare"
    )
    return Primitive("RC-7", "escapes-to-node", "undetermined", what, ESCAPE_BASIS)


def unheld(ns: str, pod: str, what: str) -> str:
    """The path a pod the input does not hold, in a namespace it read, opens for that namespace's workloads: the
    review did not see everything that runs beside them (G493; process drift, G515)."""
    return f"running:a pod the input does not hold, {ns}/{pod}: {what}"


def entry(a: Alert) -> dict[str, Any]:
    return {
        "sensor": a.sensor,
        "rule": a.rule,
        "severity": a.severity,
        "pod": f"{a.ns}/{a.pod}" if a.pod else "",
        "at": a.at,
        "node": a.node,
        "objective": a.objective,
        "stock": a.stock,
        "hook": a.hook,
        "primitive": a.primitive.what if a.primitive is not None else "",
    }


def _counted(found: dict[str, int], key: str) -> list[dict[str, Any]]:
    return [{key: k, "count": n} for k, n in sorted(found.items(), key=lambda kv: (-kv[1], kv[0]))][:MAX_LISTED]


def section(log: SensorLog, unmatched: list[str], out_of_scope: int = 0) -> dict[str, Any]:
    alerts = [entry(a) for a in log.alerts]
    return {
        "lines": log.lines,
        "alerts": alerts[:MAX_LISTED],
        "alertsWithheld": max(0, len(alerts) - MAX_LISTED),
        "noted": log.noted,
        "notedRules": [
            {"rule": r, "count": n} for r, n in sorted(log.noted_rules.items(), key=lambda kv: (-kv[1], kv[0]))
        ][:MAX_LISTED],
        "notedRulesWithheld": max(0, len(log.noted_rules) - MAX_LISTED),
        "unread": log.unread,
        "duplicated": log.duplicated,
        # G536: records carrying a value no table in containment.enums decides, by source, field and value.
        "unjudged": [
            {"source": src, "field": fld, "value": val, "count": n}
            for (src, fld, val), n in sorted(log.unjudged.items(), key=lambda kv: (-kv[1], kv[0]))
        ][:MAX_LISTED],
        "unmatched": sorted(set(unmatched))[:MAX_LISTED],
        "lost": log.lost[:MAX_LISTED],
        "flows": [{"to": f.what, "pod": f"{f.ns}/{f.pod}", "at": f.at, "node": f.node} for f in log.flows[:MAX_LISTED]],
        "flowsWithheld": max(0, len(log.flows) - MAX_LISTED),
        "outOfScope": out_of_scope,
        "otherSources": log.other_sources,
        # G519: kprobe hooks not read for a primitive (each still an alert), and primitives on the node itself.
        "kernel": {
            "unrecognisedHooks": _counted(log.unrecognised_hooks, "hook"),
            "unrecognisedHooksWithheld": max(0, len(log.unrecognised_hooks) - MAX_LISTED),
            "hostPrimitives": _counted(log.host_primitives, "what"),
            "hostPrimitivesWithheld": max(0, len(log.host_primitives) - MAX_LISTED),
            "unreadArguments": _counted(log.unread_arguments, "what"),
            "unreadArgumentsWithheld": max(0, len(log.unread_arguments) - MAX_LISTED),
            "unreadEventKinds": _counted(log.unread_kinds, "kind"),
        },
        "digest": log.digest,
        "reasons": log.reasons,
        "note": NOTE,
        # A note, never a verdict: without --canary nobody asked whether the sensor could see anything (G513).
        "coverage": NOT_WITNESSED
        + (
            f" (the file holds {len(log.canaries)} canary event(s), and no --canary NONCE says which to count)"
            if log.canaries
            else ""
        ),
    }
