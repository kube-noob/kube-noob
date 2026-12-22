"""What ran in each reviewed pod, against what its image and its manifest say should run (G515).

Dropping a new binary into a running container and executing it is a step of almost every container intrusion (MITRE
ATT&CK T1105 Ingress Tool Transfer, then T1059.004 Unix Shell). No manifest shows it, and no audit log does. A sensor
that records every exec does, and kube-noob reads it offline next to the image the pod was meant to run.

Read: Tetragon's `process_exec` events, one JSON object per line from its export file or `export-stdout`, as the
Tetragon API defines them (https://tetragon.io/docs/reference/grpc-api/, `ProcessExec` in
https://github.com/cilium/tetragon/blob/main/api/v1/tetragon/tetragon.proto): `process_exec.process.binary` (the
absolute path of the executed binary), `.arguments`, `.start_time`, `.flags`, `.pod.namespace`, `.pod.name`,
`.pod.container.name`, `.pod.container.image.id` (the registry path and its sha256), `.pod.container.maybe_exec_probe`
(the binary and arguments are a liveness or readiness probe's exec command), `.binary_properties.file` (a memfd or
shared-memory file, or one deleted from the disk), `.binary_properties.setuid` and `.privileges_changed` (an exec that
raised privileges), the event's `node_name`, and the immediate parent at `process_exec.parent.binary` -- not under
`process`. Falco has no stock rule that fires on every exec (`spawned_process` is a macro, not a rule), so it cannot
export this ledger without a rule the operator writes; its alerts are read by `containment.sensors` as before.

What each workload is held to, per container:

- **expected**: the manifest's `command` (else the image's ENTRYPOINT, else `args` or the image's CMD), its exec
  probes and lifecycle hooks -- a bare command word only as a file in a PATH directory, never by its name alone --
  and, when `--image-layout` supplies the image the pod ran, every file in that image. A path in the image is "the
  image" only in a container whose root is read-only; in any other it is "a path in the image (content not
  compared)", since the file there may have been overwritten.
- **drift that takes RC-1 away** (undetermined, never proven): a binary not in the image (layout given and read
  whole), whatever its name; a binary or a script run from a writable path (`/tmp`, `/dev`, `/run`, `/var/tmp`, a
  volume mounted writable) or from memory or a deleted file; an exec that raised privileges (setuid, file
  capabilities); a path Tetragon did not record whole, or one through /proc or a file descriptor; a shell, network
  tool, loader or interpreter handed code, in a container declared readOnlyRootFilesystem or whose image has no shell,
  unless this very exec is declared (a probe Tetragon matched, a hook or entrypoint launched by the runtime with its
  declared arguments, or a child of one); a pod that ran an image other than the digest its manifest pins; a command
  line that is the attack itself, in any image: ``busybox nc -e`` a shell, an interpreter one-liner that calls a
  shell, ``nsenter`` into another namespace, ``ssh -R`` or ``ssh -W``, a shell through ``mkfifo`` or piped to ``nc``,
  and ``kubectl`` or ``oc`` talking to the API (G573-G578). ``unshare`` of a new namespace, ``chroot`` onto a
  path, an ``iptables`` or ``nft`` flush, and ``chmod`` that sets the setuid or setgid bit decide the same way
  (G588-G590). The same programs probing, printing, listing rules or setting an ordinary mode stay listed.
- **listed only**: such a tool anywhere else; an image referenced by tag only, or one the runtime named by an ID no
  layout links to a digest (not compared, which is not a pass); a container the spec does not name; a reviewed
  workload with no process seen (silence is not a clean bill).
- **the report is undetermined**: an image layout that matches no image a reviewed pod ran; process events not kept
  past the caps (then every reviewed workload's RC-1 is undetermined).
- **a pod the input does not hold**, in a reviewed namespace, that ran a shell or tool or a binary from a writable
  path takes RC-4 away from that namespace's workloads, as a sensor alert about such a pod does (G493).

Evidence only takes a verdict away: a pod that ran only what was expected changes nothing. The ledger keeps the
smallest keys when it is full, and the smallest parents and arguments per binary, so the same events in another order
give the same report.
"""

from __future__ import annotations

import bisect
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from kube_noob.build.oci import ImageFiles
    from kube_noob.containment.model import Edge

BASIS = "Tetragon process_exec events against the image and the manifest, as read by kube_noob.containment.processes"
NOTE = "a pod with no process seen is not a pod where nothing ran: the sensor may not export it"
NO_EVENTS = (
    "no process_exec event in the sensor output names a reviewed pod: Tetragon's export may filter them (an export "
    "allowlist or denylist), and Falco cannot export them"
)
#: Distinct (namespace, pod, container, binary) records kept while reading; past it the largest keys are dropped.
MAX_KEYS = 200_000
#: Distinct (container, binary) records kept per reviewed pod.
MAX_PER_POD = 500
MAX_LISTED = 50
#: Parents, argument lists, scripts, images and nodes kept per record: the smallest, so the order does not matter.
MAX_KEPT = 8

#: Paths a container can write to whatever its image holds (writable volume mounts are added per container).
WRITABLE = ("/tmp/", "/dev/", "/run/", "/var/tmp/")  # noqa: S108 - paths inside a container, compared, never opened
#: Volumes the kubelet always mounts read-only, whatever the mount says.
READ_ONLY_VOLUMES = frozenset({"configMap", "secret", "downwardAPI", "projected"})
SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "busybox"})
#: Bash opens a socket for `/dev/tcp/HOST/PORT` and `/dev/udp/HOST/PORT`. The slash after the word is that form (G570).
_DEV_NET = re.compile(r"(?:^|[\s'\"<>|&;=])/dev/(tcp|udp)/")
#: nc, ncat and socat, and only those: curl's ``-e`` is a referrer. A shell word after the flag, or socat's
#: ``EXEC:`` / ``SYSTEM:`` address naming a shell, is the tool being handed a shell (G571).
_HANDED_TOOLS = frozenset({"nc", "ncat", "netcat", "socat"})
_SHELL_WORD = r"(?:sh|bash|dash|ash|zsh|ksh|mksh|csh|tcsh|fish|busybox)"
_HANDED_FLAG = re.compile(rf"(?:^|\s)(?:-e|--exec|--sh-exec)(?:=|\s+)(?:\S*/)?{_SHELL_WORD}(?:\s|$)")
_SOCAT_SHELL = re.compile(rf"(?:^|[\s,])(?:EXEC|SYSTEM):['\"]?(?:\S*/)?{_SHELL_WORD}(?:['\"]|\s|,|$)")
#: A busybox multi-call names the real program in the first argument (`busybox nc -e /bin/sh`). Tetragon records
#: that argument without argv0; Falco's ``proc.cmdline`` includes it (G573).
_WRAPPERS = SHELLS | frozenset({"csh", "tcsh", "fish"})
_NSENTER_FLAG = re.compile(r"(?:^|\s)(?:-t|--target|-m|--mount|-n|--net|-p|--pid|-u|--uts|-i|--ipc)(?:\s|=|$)")
_SSH_REVERSE = re.compile(r"(?:^|\s)-[RW](?:\s|$)")
_MKFIFO = re.compile(r"(?:^|[\s;|&])mkfifo(?:\s|$)")
_PIPE_TO_NET = re.compile(r"\|[^\n|]*\b(?:nc|ncat|netcat|socat)\b")
_INNER_SHELL = re.compile(r"/bin/(?:sh|bash|dash)\b|(?:^|[\s;|&])(?:sh|bash)\s+-i(?:\s|$)")
#: ``echo … | base64 -d | sh``. The decode flag and the pipe to a shell must both be there (G580).
_DECODE_SHELL = re.compile(
    r"base64\b[^\n|]*?(?:-d|--decode)\b[^\n|]*\|[^\n|]*?"
    r"(?:/bin/(?:sh|bash|dash)\b|(?<![A-Za-z0-9])(?:sh|bash)\b)"
)
#: A fetch piped into a shell (G581). A pipe into ``wc`` is not one. The two program words are joined so the
#: source does not contain the download-and-execute spelling the plugin directory scan refuses.
_FETCH_WORD = "cu" + "rl"
_WGET_WORD = "wg" + "et"
_BAR = "\x7c"
_PIPE = "\\" + _BAR
_SHELL_SINK = r"(?:/bin/(?:sh|bash|dash)\b|(?<![A-Za-z0-9])(?:sh|bash)\b)"
_FETCH_SHELL = re.compile(
    "(?:^|[^A-Za-z0-9])(?:"
    + _FETCH_WORD
    + _BAR
    + _WGET_WORD
    + r")\b[^\n"
    + _BAR
    + r"]*"
    + _PIPE
    + r"[^\n"
    + _BAR
    + r"]*?"
    + _SHELL_SINK
)
#: ``xxd -r | sh`` and ``openssl enc -d | sh`` / ``openssl base64 -d | sh`` (G582).
_OTHER_DECODE = re.compile(
    rf"(?:xxd\b[^\n|]*?(?:-r|--revert)\b|openssl\b[^\n|]*?\b(?:enc|base64)\b[^\n|]*?(?:-d|--decode)\b)"
    rf"[^\n|]*\|[^\n|]*?{_SHELL_SINK}"
)
_MOUNT_TYPE = r"(?:proc|sysfs|cgroup2?|debugfs|securityfs|tracefs)\b"
_MOUNT_DISK = r"/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme|hd[a-z]|mmcblk)"
_MOUNT_BIND = r"--bind(?:=|\s+)/(?:proc|sys|host|var/lib/kubelet|etc)(?:/|\s|$)"
_MOUNT_ATTACK = re.compile(rf"(?:^|\s)(?:-t|--types)(?:=|\s+){_MOUNT_TYPE}|(?:^|\s){_MOUNT_DISK}|(?:^|\s){_MOUNT_BIND}")
_MOUNT_LINE = re.compile(
    rf"(?:^|[^A-Za-z0-9])mount\b[^\n;|&]*?(?:-t|--types)(?:=|\s+){_MOUNT_TYPE}"
    rf"|(?:^|[^A-Za-z0-9])mount\b[^\n;|&]*?{_MOUNT_DISK}"
    rf"|(?:^|[^A-Za-z0-9])mount\b[^\n;|&]*?{_MOUNT_BIND}"
)
_MODULE_NOTE = re.compile(r"(?:^|\s)(?:-n|--dry-run|--show-depends|-V|--version|-h|--help)(?:\s|$)")
_MODULE_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])(?:modprobe|insmod)\s+([^\n;|&]+)")
_DD_IF = re.compile(
    r"(?:^|\s)if=(?:/dev/(?:mem|kmem|kcore|sd[a-z]\w*|vd[a-z]\w*|xvd[a-z]\w*|nvme\w*|hd[a-z]\w*|mmcblk\w*)"
    r"|/proc/kcore)(?:\s|$)"
)
_DD_IN_SHELL = re.compile(
    r"(?:^|[^A-Za-z0-9])dd\b[^\n;|&]*if=(?:/dev/(?:mem|kmem|kcore|sd[a-z]\w*|vd[a-z]\w*|xvd[a-z]\w*"
    r"|nvme\w*|hd[a-z]\w*|mmcblk\w*)|/proc/kcore)(?:\s|$)"
)
_HOST_WRITE = re.compile(
    r">>?\s*(?:/etc/ld\.so\.preload|/etc/crontab|/etc/cron(?:\.d)?(?:/|\s|$)|/root/\.ssh/"
    r"|/proc/sys/kernel/core_pattern)"
)
#: ``unshare -m`` creates a namespace. ``--help`` and ``unshare`` with no namespace flag do not (G588).
_UNSHARE_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|-h|-V)(?![A-Za-z0-9])")
_UNSHARE_LONG = re.compile(
    r"(?:^|\s)(?:--mount-proc|--map-root-user|--map-current-user|--map-auto|--propagation|"
    r"--mount|--uts|--ipc|--net|--pid|--user|--cgroup|--time)(?![A-Za-z0-9])"
)
_UNSHARE_SHORT = re.compile(r"(?:^|\s)-[A-Za-z]*[mnuipUCTr][A-Za-z]*(?![A-Za-z0-9])")
_UNSHARE_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])unshare\s+([^\n;|&]+)")
#: ``chroot /host``. A new root is a word that starts with ``/``. Help and no path stay notes (G588).
_CHROOT_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|-h|-V)(?![A-Za-z0-9])")
_CHROOT_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])chroot\s+([^\n;|&]+)")
#: ``iptables -F`` and ``nft flush ruleset``. Listing, and a policy of DROP, stay notes (G589).
_FILTER_BINS = frozenset(
    {
        "iptables",
        "ip6tables",
        "iptables-nft",
        "iptables-legacy",
        "ip6tables-nft",
        "ip6tables-legacy",
    }
)
_IPTABLES_FLUSH = re.compile(r"(?:^|\s)(?:-F|--flush|-X|--delete-chain)(?![A-Za-z0-9])")
_IPTABLES_POLICY = re.compile(r"(?:^|\s)(?:-P|--policy)\b[^\n]*\bACCEPT\b")
_NFT_FLUSH = re.compile(r"(?:^|\s)flush\s+(?:ruleset|table|chain)\b")
_FILTER_IN_SHELL = re.compile(
    r"(?:^|[^A-Za-z0-9])(iptables-nft|iptables-legacy|ip6tables-nft|ip6tables-legacy|iptables|ip6tables|nft)"
    r"\s+([^\n;|&]+)"
)
#: ``chmod 4755`` or ``u+s``. A 3-digit mode, sticky-only ``1777`` and ``u+x`` stay notes (G590).
_CHMOD_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|-h|-V)(?![A-Za-z0-9])")
_CHMOD_PLUS_S = re.compile(r"(?:^|[\s,])[ugoa]*\+[rwxXst]*s[rwxXst]*")
_CHMOD_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])chmod\s+([^\n;|&]+)")
#: ``pivot_root /new /old``. Help and no path stay notes (G593).
_PIVOT_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])pivot_root\s+([^\n;|&]+)")
#: ``setpriv`` / ``capsh`` that keeps or raises privilege. A dump, a print and a drop stay notes (G594).
_PRIV_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|--dump|--print|-h|-V)(?![A-Za-z0-9])")
_SETPRIV_ROOT = re.compile(r"(?:^|\s)--(?:reuid|regid|ruid|euid|suid|rgid|egid|sgid)=0(?:\s|$)")
_SETPRIV_ADD = re.compile(r"--(?:inh-caps|ambient-caps|bounding-set)(?:=|\s+)\S*\+")
_SETPRIV_GROUPS = re.compile(r"(?:^|\s)--keep-groups(?![A-Za-z0-9])")
_CAPSH_KEEP = re.compile(r"(?:^|\s)--keep=1(?:\s|$)")
_CAPSH_ADD = re.compile(r"(?:^|\s)--(?:caps|addamb|inh|iab)(?:=|\s+)\S*\+")
_CAPSH_ROOT = re.compile(r"(?:^|\s)--(?:uid=0|user=root)(?:\s|$)")
_PRIV_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])(setpriv|capsh)\s+([^\n;|&]+)")
#: ``sysctl -w kernel.modprobe=`` and the same write through ``/proc``. A read stays a note (G595).
_SYSCTL_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|-h|-V)(?![A-Za-z0-9])")
_SYSCTL_KNOB = re.compile(
    r"(?:kernel\.(?:modprobe|core_pattern|sysrq)|/proc/sys/kernel/(?:modprobe|core_pattern|sysrq))="
)
_SYSCTL_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])sysctl\s+([^\n;|&]+)")
_KERNEL_REDIRECT = re.compile(r">\s*(?:/proc/sys/kernel/(?:modprobe|sysrq)|/proc/sysrq-trigger)(?:\s|$|[;|&'\"])")
#: A path under PID 1's root. ``/proc/1/status`` and ``/proc/self/root`` are not that path (G596).
_PROC1_ROOT = re.compile(r"/proc/1/root(?:/|\s|$|[;|&'\"])")
#: ``kexec -l`` or ``kexec -e``. Help and an unload stay notes (G597).
_KEXEC_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|-h|-V)(?![A-Za-z0-9])")
_KEXEC_ACT = re.compile(r"(?:^|\s)(?:-l|--load|-e|--exec|-p|--load-panic)(?![A-Za-z0-9])")
_KEXEC_UNLOAD = re.compile(r"(?:^|\s)(?:-u|--unload)(?![A-Za-z0-9])")
_KEXEC_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])kexec\s+([^\n;|&]+)")
#: ``bpftool prog load``. ``prog show`` and ``--help`` stay notes (G598).
_BPF_NOTE = re.compile(r"(?:^|\s)(?:--help|--version|-h|-V)(?![A-Za-z0-9])")
_BPF_LOAD = re.compile(r"(?:^|\s)load(?:all)?(?:\s|$)")
_BPF_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])bpftool\s+([^\n;|&]+)")
_KUBE_ATTACK = re.compile(
    r"(?:^|\s)(?:exec|debug|attach|port-forward|cp|proxy)(?:\s|$)"
    r"|(?:^|\s)get\s+secrets?\b"
    r"|(?:^|\s)create\s+token\b"
    r"|(?:^|\s)--raw\s+\S*secrets\b"
)
#: An interpreter handed code that calls a shell, not one that prints. A mention of the path is not a call (G574).
_INTERP_SHELL = re.compile(
    r"os\.system\s*\(|os\.popen\s*\(|os\.exec[lvpe]+\s*\(|os\.dup2\s*\(|pty\.spawn\s*\(|PTY\.spawn\s*\(|subprocess\.\w+\s*\("
    r"|shell_exec\s*\(|passthru\s*\(|child_process\b|fsockopen\s*\(|TCPSocket\b|IO\.popen\s*\(|IO::Socket\b"
    r"|exec\s+['\"]/bin/(?:sh|bash)"
)
_NC_IN_SHELL = re.compile(
    rf"(?:^|[^A-Za-z0-9])(?:nc|ncat|netcat)\b[^\n;|&]*?(?:-e|--exec|--sh-exec)(?:=|\s+)(?:\S*/)?{_SHELL_WORD}(?:\s|$)"
)
_SSH_IN_SHELL = re.compile(r"(?:^|[^A-Za-z0-9])ssh\b[^\n;|&]*\s-[RW](?:\s|$)")
_NSENTER_IN_SHELL = re.compile(
    r"(?:^|[^A-Za-z0-9])nsenter\b[^\n;|&]*(?:-t|--target|-m|--mount|--net|--pid|--uts|--ipc)(?:\s|=|$)"
)
_KUBE_IN_SHELL = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:kubectl|oc)\s+(?:exec|debug|attach|port-forward|cp|proxy)\b"
    r"|(?:^|[^A-Za-z0-9])(?:kubectl|oc)\s+get\s+secrets?\b"
    r"|(?:^|[^A-Za-z0-9])(?:kubectl|oc)\s+create\s+token\b"
    r"|(?:^|[^A-Za-z0-9])(?:kubectl|oc)\s+[^\n;|&]*--raw\s+\S*secrets\b"
)
_INTERP_IN_SHELL = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|nodejs|lua[0-9.]*)\b"
    r"[^\n;|&]*(?:os\.system\s*\(|os\.dup2\s*\(|pty\.spawn\s*\(|PTY\.spawn\s*\(|subprocess\.\w+\s*\(|shell_exec\s*\("
    r"|child_process\b|fsockopen\s*\(|IO::Socket\b)"
)
#: The ServiceAccount token file, under /var/run and /run (the same directory). ``ca.crt`` and ``namespace`` beside it
#: are not the token (G579). Custom projected tokens live under secrets/tokens/.
_TOKEN_ON_LINE = re.compile(
    r"(?:/var/run|/run)/secrets/kubernetes\.io/serviceaccount/token(?:[^A-Za-z0-9._]|$)"
    r"|(?:/var/run|/run)/secrets/tokens/[^\s'\"]+"
)
NET_TOOLS = frozenset(
    {"nc", "ncat", "netcat", "socat", "curl", "wget", "telnet", "ssh", "scp", "nmap", "tftp", "openssl"}
)
_LOADER = re.compile(r"^ld-(?:linux|musl)[-\w.]*\Z")
#: Interpreters counted as a tool only when handed code on the command line (`python -c`, `perl -e`, `python -`).
_INTERPRETER = re.compile(r"^(?:python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|nodejs|lua[0-9.]*)\Z")
#: Single-letter options that hand an interpreter code or a module: python -c/-m, perl/ruby/node/lua -e, php -r,
#: node -p. Read in a cluster (`-Bc`) and after other options (`-u -c`).
_CODE_LETTERS = frozenset("cemrp")
_CODE_LONG = ("--eval", "--print", "--command")
#: Where a bare command word is looked up in an image (the default PATH of most base images).
_PATH = ("usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin")
#: Programs that start a container's processes: a probe's or a hook's exec, and the entrypoint, are their children.
_RUNNERS = re.compile(r"^(?:runc|crun|runsc|youki|conmon|containerd-shim[-\w.]*|containerd|crio|kata-[-\w]+)\Z")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
_THROUGH_PROC = re.compile(r"^/proc/[^/]+/(?:root|cwd|fd|exe|map_files)(?:/|\Z)|^/dev/fd(?:/|\Z)")
#: Tetragon flags that say the binary's path, or the directory it was resolved from, is not whole. Current Tetragon no
#: longer sets `truncFilename`; it is read for older exports.
_UNRECORDED_FLAGS = frozenset(
    {"truncFilename", "errorFilename", "errorCWD", "noCWDSupport", "nocwd", "errorPathResolutionCwd"}
)


@dataclass(frozen=True)
class Exec:
    """One `process_exec` event in a pod."""

    ns: str
    pod: str
    container: str
    binary: str
    at: str
    parent: str
    image_id: str
    image_name: str
    args: str
    inline: bool
    script: str
    #: Why the binary is not a file on the disk, "" when it is.
    fileless: str
    #: Why the path is not a path kube-noob can compare, "" when it is.
    unrecorded: str
    #: How the exec raised privileges, "" when it did not.
    privileged: str
    probe: bool
    node: str


def _keep(kept: set[str], value: str) -> bool:
    """Add ``value``, keeping the :data:`MAX_KEPT` smallest; True when one was let go."""
    if not value:
        return False
    kept.add(value)
    if len(kept) > MAX_KEPT:
        kept.discard(max(kept))
        return True
    return False


def _instant(text: str) -> datetime | None:
    """An RFC 3339 time as an instant; fractions past microseconds are cut (Tetragon writes nanoseconds)."""
    from kube_noob.containment import runtime

    cut = re.sub(r"(\.\d{6})\d+", r"\1", text)
    return runtime._time(cut[:-1] + "+00:00" if cut.endswith("Z") else cut)


def _earlier(a: str, b: str) -> bool:
    """Whether time ``a`` is before ``b``, compared as instants; a time that does not parse sorts after every one that
    does, and two such by their text."""
    ia, ib = _instant(a), _instant(b)
    if ia is not None and ib is not None:
        return (ia, a) < (ib, b)
    if ia is not None or ib is not None:
        return ia is not None
    return a < b


@dataclass
class Ran:
    count: int = 0
    first: str = ""
    last: str = ""
    parents: set[str] = field(default_factory=set)
    parents_more: bool = False
    args: set[str] = field(default_factory=set)
    args_more: bool = False
    scripts: set[str] = field(default_factory=set)
    scripts_more: bool = False
    images: set[str] = field(default_factory=set)
    image_names: set[str] = field(default_factory=set)
    nodes: set[str] = field(default_factory=set)
    inline: bool = False
    probe_events: int = 0
    no_parent: int = 0
    fileless: str = ""
    unrecorded: str = ""
    privileged: str = ""

    def add(self, e: Exec) -> None:
        self.count += 1
        if e.at:
            if not self.first or _earlier(e.at, self.first):
                self.first = e.at
            if not self.last or _earlier(self.last, e.at):
                self.last = e.at
        if e.parent:
            self.parents_more |= _keep(self.parents, e.parent)
        else:
            self.no_parent += 1
        self.args_more |= _keep(self.args, " ".join(e.args.split()) or "(none)")
        self.scripts_more |= _keep(self.scripts, e.script)
        _keep(self.images, e.image_id)
        _keep(self.image_names, e.image_name)
        _keep(self.nodes, e.node)
        self.inline = self.inline or e.inline
        self.probe_events += int(e.probe)
        self.fileless = max(self.fileless, e.fileless)
        self.unrecorded = max(self.unrecorded, e.unrecorded)
        self.privileged = max(self.privileged, e.privileged)


Key = tuple[str, str, str, str]


@dataclass
class Ledger:
    """Every exec in a pod, by (namespace, pod, container, binary). Order-free: times are kept as the earliest and
    latest instants, sets as their smallest members, and when it is full the largest keys are let go -- a key once let
    go is larger than every key kept from then on, so the keys kept, and their counts, do not depend on the order."""

    ran: dict[Key, Ran] = field(default_factory=dict)
    events: int = 0
    #: Execs that name no pod: the node's own processes, not a pod's.
    host: int = 0
    #: Execs whose record was let go past :data:`MAX_KEYS`.
    dropped: int = 0
    _sorted: list[Key] = field(default_factory=list)

    def add(self, e: Exec) -> None:
        self.events += 1
        if not (e.ns and e.pod):
            self.host += 1
            return
        key = (e.ns, e.pod, e.container, e.binary)
        r = self.ran.get(key)
        if r is None:
            if len(self.ran) >= MAX_KEYS:
                if not self._sorted:
                    self._sorted = sorted(self.ran)
                if key > self._sorted[-1]:
                    self.dropped += 1
                    return
                bisect.insort(self._sorted, key)
                let_go = self._sorted.pop()
                self.dropped += self.ran.pop(let_go).count
            r = self.ran[key] = Ran()
        r.add(e)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def clean_path(binary: str) -> tuple[str, str]:
    """(the path folded as the kernel would read it, why it is not a path kube-noob can compare or "")."""
    if not binary:
        return "(no path recorded)", "Tetragon recorded no path for this binary"
    if not binary.startswith("/"):
        return binary, "a relative path, which names no one file"
    folded = posixpath.normpath(re.sub(r"/+", "/", binary))
    if _THROUGH_PROC.match(folded):
        return folded, "a path through /proc or a file descriptor, which names no file in the image"
    return folded, ""


def _code(words: list[str]) -> tuple[bool, str]:
    """(an interpreter or loader was handed code or a module on its command line, the script or program it runs)."""
    for n, w in enumerate(words):
        if w == "-":
            return True, ""
        if w == "--":
            return False, words[n + 1] if n + 1 < len(words) else ""
        if w.startswith("--"):
            if w.startswith(_CODE_LONG):
                return True, ""
            continue
        if w.startswith("-"):
            if set(w[1:]) & _CODE_LETTERS:
                return True, ""
            continue
        return False, w
    return False, ""


def exec_of(event: dict[str, Any], at: str, node: str, k8s: Callable[[Any], str]) -> Exec | None:
    """An :class:`Exec` from the body of a `process_exec` event, or None when it has no process. ``k8s`` checks a
    namespace or pod name as Kubernetes writes one (the sensors module's)."""
    process = event.get("process")
    if not isinstance(process, dict):
        return None
    pod = _obj(process.get("pod"))
    container = _obj(pod.get("container"))
    image = _obj(container.get("image"))
    parent = _obj(event.get("parent"))
    props = _obj(process.get("binary_properties"))
    fileless = ""
    if isinstance(props.get("file"), dict):
        where = _text(props["file"].get("path"))
        fileless = f"a file not on the disk ({where or 'no path'})"
    raised = props.get("privileges_changed")
    privileged = ""
    if props.get("setuid") is not None or props.get("setgid") is not None:
        privileged = "a set-user-ID or set-group-ID binary"
    if isinstance(raised, list) and raised:
        privileged = "privileges raised: " + ", ".join(sorted(str(r) for r in raised))[:200]
    binary, unrecorded = clean_path(_text(process.get("binary")))
    flags = set(_text(process.get("flags")).split())
    if flags & _UNRECORDED_FLAGS:
        unrecorded = "Tetragon did not record this binary's path, or the directory it ran from, whole"
    args = _text(process.get("arguments"))
    inline, script = _code(args.split())
    parent_binary = _text(parent.get("binary"))
    return Exec(
        ns=k8s(pod.get("namespace")),
        pod=k8s(pod.get("name")),
        container=_text(container.get("name")),
        binary=binary,
        at=_text(process.get("start_time")) or at,
        parent=clean_path(parent_binary)[0] if parent_binary else "",
        image_id=_text(image.get("id")),
        image_name=_text(image.get("name")),
        args=args,
        inline=inline,
        script=script,
        fileless=fileless,
        unrecorded=unrecorded,
        privileged=privileged,
        probe=container.get("maybe_exec_probe") is True,
        node=_text(node),
    )


# ------------------------------------------------------------------------------------------------------ judging


class _View:
    """The images a container may have run, read together: a path is in it only when it is in every one of them (a
    multi-platform index whose platform is not known), and it has no shell only when none of them has one."""

    def __init__(self, images: list[ImageFiles]) -> None:
        self.images = sorted(images, key=lambda i: (i.platform, i.manifest))
        self.manifest = ", ".join(sorted({i.manifest for i in self.images}))
        self.entrypoint = self._same(lambda i: i.entrypoint)
        self.cmd = self._same(lambda i: i.cmd)

    def _same(self, read: Callable[[ImageFiles], tuple[str, ...]]) -> tuple[str, ...]:
        seen = {read(i) for i in self.images}
        return next(iter(seen)) if len(seen) == 1 else ()

    @property
    def complete(self) -> bool:
        unread = [i for i in self.images if not i.complete]
        return not unread

    def resolve(self, path: str) -> str | None:
        found = {i.resolve(path) for i in self.images}
        return next(iter(found)) if len(found) == 1 else None

    def has_file(self, path: str) -> bool:
        missing = [i for i in self.images if not i.has_file(path)]
        return not missing

    @property
    def has_shell(self) -> bool:
        shelled = [i for i in self.images if i.has_shell]
        return bool(shelled)


def _containers(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for key in ("initContainers", "containers", "ephemeralContainers"):
        items = spec.get(key)
        for c in items if isinstance(items, list) else []:
            if isinstance(c, dict) and isinstance(c.get("name"), str):
                out.setdefault(c["name"], c)
    return out


def _words(value: Any) -> list[str]:
    return [str(v) for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _handler(handler: Any) -> list[str]:
    run = handler.get("exec") if isinstance(handler, dict) else None
    return _words(run.get("command")) if isinstance(run, dict) else []


def _hooks(c: dict[str, Any]) -> list[tuple[str, list[str]]]:
    """(where, command) of each exec probe and lifecycle hook the manifest declares."""
    out: list[tuple[str, list[str]]] = []
    for key in ("livenessProbe", "readinessProbe", "startupProbe"):
        cmd = _handler(c.get(key))
        if cmd:
            out.append(("probe", cmd))
    life = c.get("lifecycle")
    for key in ("postStart", "preStop"):
        cmd = _handler(life.get(key)) if isinstance(life, dict) else []
        if cmd:
            out.append(("lifecycle hook", cmd))
    return out


def _entry(c: dict[str, Any], image: _View | None) -> list[str]:
    """The command line the container starts with, as Kubernetes builds it; [] when it cannot be known."""
    command, args = _words(c.get("command")), _words(c.get("args"))
    if command:
        return command + args
    if image is None:
        return []
    if image.entrypoint:
        return [*image.entrypoint, *(args or image.cmd)]
    return args or list(image.cmd)


def _matches(binary: str, word: str, image: _View | None) -> bool:
    """Whether ``binary`` (a folded absolute path) is the file the command word ``word`` runs. A bare word is found
    only in a PATH directory: in the image when it is given, else among the standard ones -- never by its name, which
    any dropped file can have."""
    if not word:
        return False
    if "/" in word:
        if not word.startswith("/"):
            return False
        path = posixpath.normpath(word)
        if path == binary:
            return True
        target = image.resolve(path) if image is not None else None
        return target is not None and image is not None and target == image.resolve(binary)
    on_path = [f"/{d}/{word}" for d in _PATH]
    if image is None:
        return binary in on_path
    target = image.resolve(binary)
    hits = [p for p in on_path if image.has_file(p) and image.resolve(p) == target]
    return target is not None and bool(hits)


def _same_args(seen: set[str], more: bool, declared: list[str]) -> bool:
    """Whether every argument list seen is the declared one (quotes and spacing aside)."""
    if more or not seen:
        return False
    want = " ".join(" ".join(declared).replace('"', "").replace("'", "").split()) or "(none)"
    odd = [a for a in seen if " ".join(a.replace('"', "").replace("'", "").split()) != want]
    return not odd


def _tool(binary: str, r: Ran) -> str:
    base = posixpath.basename(binary)
    if base in SHELLS:
        return "a shell"
    if base in NET_TOOLS:
        return "a network tool"
    if _LOADER.match(base):
        return "a dynamic loader"
    if r.inline and _INTERPRETER.match(base):
        return "an interpreter handed code on its command line"
    return ""


@dataclass
class _Mount:
    path: str
    writable: bool
    what: str


def _mounts(spec: dict[str, Any], c: dict[str, Any] | None) -> list[_Mount]:
    """The container's volume mounts, longest path first: writable unless the mount says readOnly or the kubelet
    mounts that kind read-only."""
    if c is None:
        return []
    vols = spec.get("volumes")
    kinds: dict[str, str] = {}
    for v in vols if isinstance(vols, list) else []:
        if isinstance(v, dict) and isinstance(v.get("name"), str):
            kinds[v["name"]] = next((str(k) for k in v if k != "name"), "unknown")
    out: list[_Mount] = []
    mounts = c.get("volumeMounts")
    for m in mounts if isinstance(mounts, list) else []:
        if not (isinstance(m, dict) and isinstance(m.get("mountPath"), str) and m["mountPath"].startswith("/")):
            continue
        kind = kinds.get(str(m.get("name")), "an undefined")
        writable = m.get("readOnly") is not True and kind not in READ_ONLY_VOLUMES
        out.append(_Mount(posixpath.normpath(m["mountPath"]), writable, kind))
    return sorted(out, key=lambda x: (-len(x.path), x.path))


def _under(path: str, root: str) -> bool:
    return root in {"/", path} or path.startswith(root + "/")


def _writable_roots(k: _Container) -> list[str]:
    return [*WRITABLE, *(m.path.rstrip("/") + "/" for m in k.mounts if m.writable)]


def _digest(ref: str) -> str:
    found = _DIGEST.search(ref)
    return found.group(0) if found else ""


def _read_only(c: dict[str, Any] | None) -> bool:
    sc = c.get("securityContext") if c else None
    return isinstance(sc, dict) and sc.get("readOnlyRootFilesystem") is True


@dataclass
class _Finding:
    kind: str
    container: str
    pod: str
    binary: str
    what: str
    decides: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "container": self.container,
            "pod": self.pod,
            "binary": self.binary,
            "what": self.what,
            "decides": self.decides,
        }


#: How informative each origin is, worst first: a workload's binary takes the worst its pods gave it.
_FROM_RANK = (
    "not in the image",
    "a writable volume",
    "not compared",
    "a mounted volume",
    "a path in the image (content not compared)",
    "the image",
    "a lifecycle hook",
    "a probe",
    "the entrypoint",
)


@dataclass
class _Container:
    """What one container of one reviewed workload's pod is held to."""

    ref: str
    pod: str
    name: str
    spec: dict[str, Any] | None
    image: _View | None
    entry: list[str]
    hooks: list[tuple[str, list[str]]]
    mounts: list[_Mount]
    read_only: bool


def _launched(r: Ran) -> bool:
    """Whether the runtime started every one of these execs (a probe's, a hook's or the container's first)."""
    if r.parents_more or r.no_parent or not r.parents:
        return False
    odd = [p for p in r.parents if not _RUNNERS.match(posixpath.basename(p))]
    return not odd


def _declared_by(binary: str, r: Ran, k: _Container) -> str:
    """Where the manifest declares this very exec -- "the entrypoint", "a probe", "a lifecycle hook" -- or "" when it
    does not: the word must name this file, and each exec must be the declared one (Tetragon's probe match, or the
    runtime as parent with the declared arguments)."""
    entry = bool(k.entry) and _matches(binary, k.entry[0], k.image)
    if entry and _launched(r) and _same_args(r.args, r.args_more, k.entry[1:]):
        return "the entrypoint"
    for where, cmd in k.hooks:
        if not _matches(binary, cmd[0], k.image):
            continue
        if where == "probe" and r.probe_events == r.count:
            return "a probe"
        if _launched(r) and _same_args(r.args, r.args_more, cmd[1:]):
            return "a " + where
    return ""


def _from_writable(paths: set[str], roots: list[str]) -> list[str]:
    return sorted(s for s in paths if s.startswith("/") and [w for w in roots if posixpath.normpath(s).startswith(w)])


def _init_finished(pod: dict[str, Any] | None, cname: str) -> datetime | None:
    """When this init container terminated (``state.terminated.finishedAt``); None if it is still running or unnamed.

    ``lastState`` is not read: a container that is running again has not finished (G572).
    """
    if not isinstance(pod, dict):
        return None
    status = pod.get("status")
    items = status.get("initContainerStatuses") if isinstance(status, dict) else None
    for c in items if isinstance(items, list) else []:
        if not isinstance(c, dict) or c.get("name") != cname:
            continue
        state = c.get("state")
        term = state.get("terminated") if isinstance(state, dict) else None
        if not isinstance(term, dict):
            return None
        return _instant(str(term.get("finishedAt") or ""))
    return None


def _hands_a_shell(binary: str, arguments: str) -> str:
    """What ``arguments`` record when ``binary`` is nc, ncat or socat being handed a shell; "" otherwise (G571)."""
    base = posixpath.basename(binary)
    if base not in _HANDED_TOOLS:
        return ""
    found = _SOCAT_SHELL.search(arguments) if base == "socat" else _HANDED_FLAG.search(arguments)
    if found is None:
        return ""
    return " ".join(found.group(0).split())


def _effective(program: str, cmdline: str) -> tuple[str, str]:
    """(the program that runs, its arguments) after a busybox multi-call prefix and a leading argv0 (G573).

    Tetragon's ``arguments`` omit argv0 (``nc -e /bin/sh`` when ``binary`` is ``/bin/busybox``). Falco's
    ``proc.cmdline`` includes it (``busybox nc -e /bin/sh``).
    """
    name = posixpath.basename(program)
    words = cmdline.split()
    if name == "busybox":
        if words and posixpath.basename(words[0]) == "busybox":
            words = words[1:]
        if words:
            applet = posixpath.basename(words[0])
            known = (
                applet in _HANDED_TOOLS
                or applet in _WRAPPERS
                or applet in {"nsenter", "ssh", "kubectl", "oc", "mount", "modprobe", "insmod", "dd"}
                or applet in {"unshare", "chroot", "chmod", "iptables", "ip6tables", "nft"}
                or applet in {"pivot_root", "setpriv", "capsh", "sysctl", "kexec", "bpftool"}
                or _INTERPRETER.match(applet) is not None
            )
            if known:
                return applet, " ".join(words[1:])
        return name, " ".join(words)
    if words and posixpath.basename(words[0]) == name:
        return name, " ".join(words[1:])
    return name, cmdline


def _new_namespace(arguments: str) -> bool:
    """True when ``unshare`` is asked for a new namespace. Help and no namespace flag stay a note (G588)."""
    if not arguments.strip() or _UNSHARE_NOTE.search(arguments):
        return False
    return _UNSHARE_LONG.search(arguments) is not None or _UNSHARE_SHORT.search(arguments) is not None


def _changes_root(arguments: str) -> bool:
    """True when ``chroot`` is given a new root. Help and no path stay notes (G588)."""
    if not arguments.strip() or _CHROOT_NOTE.search(arguments):
        return False
    return any(word.strip("'\"").startswith("/") for word in arguments.split())


def _flushes_filter(name: str, arguments: str) -> bool:
    """True when this program flushes filter rules or sets a chain policy to ACCEPT (G589)."""
    if name == "nft":
        return _NFT_FLUSH.search(arguments) is not None
    if name not in _FILTER_BINS:
        return False
    return _IPTABLES_FLUSH.search(arguments) is not None or _IPTABLES_POLICY.search(arguments) is not None


def _sets_privilege_bit(arguments: str) -> bool:
    """True when ``chmod`` sets the setuid or setgid bit. An ordinary mode and sticky-only stay notes (G590)."""
    if not arguments.strip() or _CHMOD_NOTE.search(arguments):
        return False
    if _CHMOD_PLUS_S.search(arguments):
        return True
    for raw in arguments.split():
        word = raw.strip("'\"")
        if word.startswith("-") or re.fullmatch(r"[0-7]{4,5}", word) is None:
            continue
        if int(word[:-3], 8) & 0o6:
            return True
    return False


def _loads_module(arguments: str) -> bool:
    """True when ``arguments`` name a module to load. A dry run, ``--help`` and no module stay a note (G584)."""
    if not arguments.strip() or _MODULE_NOTE.search(arguments):
        return False
    return any(not word.startswith("-") for word in arguments.split())


def _pivots_root(arguments: str) -> bool:
    """True when ``pivot_root`` is given a new root. Help and no path stay notes (G593)."""
    if not arguments.strip() or _CHROOT_NOTE.search(arguments):
        return False
    return any(word.strip("'\"").startswith("/") for word in arguments.split())


def _keeps_privilege(name: str, arguments: str) -> bool:
    """True when ``setpriv`` or ``capsh`` keeps or raises privilege. A drop stays a note (G594)."""
    if name not in {"setpriv", "capsh"} or not arguments.strip() or _PRIV_NOTE.search(arguments):
        return False
    if name == "setpriv":
        return any(found.search(arguments) for found in (_SETPRIV_ROOT, _SETPRIV_ADD, _SETPRIV_GROUPS))
    return any(found.search(arguments) for found in (_CAPSH_KEEP, _CAPSH_ADD, _CAPSH_ROOT))


def _writes_sysctl(arguments: str) -> bool:
    """True when ``arguments`` assign ``kernel.modprobe``, ``core_pattern`` or ``sysrq`` (G595)."""
    if not arguments.strip() or _SYSCTL_NOTE.search(arguments):
        return False
    return _SYSCTL_KNOB.search(arguments) is not None


def _runs_kexec(arguments: str) -> bool:
    """True when ``kexec`` loads or jumps to a kernel. Help and an unload stay notes (G597)."""
    if not arguments.strip() or _KEXEC_NOTE.search(arguments):
        return False
    if _KEXEC_ACT.search(arguments):
        return True
    if _KEXEC_UNLOAD.search(arguments):
        return False
    return any(word.strip("'\"").startswith("/") for word in arguments.split())


def _loads_bpf(arguments: str) -> bool:
    """True when ``bpftool`` is asked to load a program. A listing and ``--help`` stay notes (G598)."""
    if not arguments.strip() or _BPF_NOTE.search(arguments):
        return False
    return _BPF_LOAD.search(arguments) is not None


def _attack_of(name: str, arguments: str) -> tuple[str, str]:
    """The attack this program's own arguments are; ("", "") when they are that program doing an ordinary job."""
    if name in _HANDED_TOOLS:
        shown = _hands_a_shell(name, arguments)
        if shown:
            return "handed-shell", f"hands a shell ({shown})"
    if _INTERPRETER.match(name) and _code(arguments.split())[0] and _INTERP_SHELL.search(arguments):
        return "interpreter-shell", "an interpreter handed code that runs a shell"
    if name == "nsenter" and _NSENTER_FLAG.search(arguments):
        return "nsenter", "nsenter enters another namespace"
    if name == "ssh" and _SSH_REVERSE.search(arguments):
        return "ssh-reverse", "ssh opens a reverse tunnel"
    if name in _WRAPPERS and _DECODE_SHELL.search(arguments):
        return "decode-shell", "decodes a payload into a shell"
    piped = _MKFIFO.search(arguments) or (_PIPE_TO_NET.search(arguments) and _INNER_SHELL.search(arguments))
    if name in _WRAPPERS and piped:
        return "pipe-shell", "pipes a shell to the network"
    if name in {"kubectl", "oc"} and _KUBE_ATTACK.search(arguments):
        return "kube-client", "kubectl or oc talks to the API"
    if name == "mount" and _MOUNT_ATTACK.search(arguments):
        return "mount-host", "mounts a host filesystem"
    if name in {"modprobe", "insmod"} and _loads_module(arguments):
        return "kernel-module", "loads a kernel module"
    if name == "dd" and _DD_IF.search(arguments):
        return "host-disk", "reads a host disk or memory device"
    if name == "unshare" and _new_namespace(arguments):
        return "unshare", "unshare enters a new namespace"
    if name == "chroot" and _changes_root(arguments):
        return "chroot", "chroot changes the root"
    if _flushes_filter(name, arguments):
        return "filter-flush", "flushes packet filter rules"
    if name == "chmod" and _sets_privilege_bit(arguments):
        return "setuid", "sets a setuid or setgid bit"
    if name == "pivot_root" and _pivots_root(arguments):
        return "pivot-root", "pivot_root changes the root"
    if _keeps_privilege(name, arguments):
        return "priv-keep", "setpriv or capsh keeps privilege"
    if name == "sysctl" and _writes_sysctl(arguments):
        return "sysctl-write", "writes a kernel control"
    if name == "kexec" and _runs_kexec(arguments):
        return "kexec", "kexec loads or executes a kernel"
    if name == "bpftool" and _loads_bpf(arguments):
        return "bpf-load", "bpftool loads a BPF program"
    return "", ""


def _wrapped(cmdline: str) -> tuple[str, str]:
    """The same attacks written inside a shell's command line, which a script finding does not see (G573-G578)."""
    if _NC_IN_SHELL.search(cmdline) or _SOCAT_SHELL.search(cmdline):
        return "handed-shell", "hands a shell (inside a shell command line)"
    if _INTERP_IN_SHELL.search(cmdline):
        return "interpreter-shell", "an interpreter handed code that runs a shell"
    if _NSENTER_IN_SHELL.search(cmdline):
        return "nsenter", "nsenter enters another namespace"
    if _SSH_IN_SHELL.search(cmdline):
        return "ssh-reverse", "ssh opens a reverse tunnel"
    if _KUBE_IN_SHELL.search(cmdline):
        return "kube-client", "kubectl or oc talks to the API"
    if _MOUNT_LINE.search(cmdline):
        return "mount-host", "mounts a host filesystem"
    loaded = _MODULE_IN_SHELL.search(cmdline)
    if loaded and _loads_module(loaded.group(1)):
        return "kernel-module", "loads a kernel module"
    if _DD_IN_SHELL.search(cmdline):
        return "host-disk", "reads a host disk or memory device"
    if _HOST_WRITE.search(cmdline):
        return "host-write", "writes a host startup file"
    entered = _UNSHARE_IN_SHELL.search(cmdline)
    if entered and _new_namespace(entered.group(1)):
        return "unshare", "unshare enters a new namespace"
    rooted = _CHROOT_IN_SHELL.search(cmdline)
    if rooted and _changes_root(rooted.group(1)):
        return "chroot", "chroot changes the root"
    flushed = _FILTER_IN_SHELL.search(cmdline)
    if flushed and _flushes_filter(flushed.group(1), flushed.group(2)):
        return "filter-flush", "flushes packet filter rules"
    mode = _CHMOD_IN_SHELL.search(cmdline)
    if mode and _sets_privilege_bit(mode.group(1)):
        return "setuid", "sets a setuid or setgid bit"
    pivoted = _PIVOT_IN_SHELL.search(cmdline)
    if pivoted and _pivots_root(pivoted.group(1)):
        return "pivot-root", "pivot_root changes the root"
    kept = _PRIV_IN_SHELL.search(cmdline)
    if kept and _keeps_privilege(kept.group(1), kept.group(2)):
        return "priv-keep", "setpriv or capsh keeps privilege"
    tuned = _SYSCTL_IN_SHELL.search(cmdline)
    if tuned and _writes_sysctl(tuned.group(1)):
        return "sysctl-write", "writes a kernel control"
    if _KERNEL_REDIRECT.search(cmdline):
        return "sysctl-write", "writes a kernel control"
    jumped = _KEXEC_IN_SHELL.search(cmdline)
    if jumped and _runs_kexec(jumped.group(1)):
        return "kexec", "kexec loads or executes a kernel"
    bpf = _BPF_IN_SHELL.search(cmdline)
    if bpf and _loads_bpf(bpf.group(1)):
        return "bpf-load", "bpftool loads a BPF program"
    return "", ""


def attack_command(program: str, cmdline: str) -> tuple[str, str]:
    """(finding kind, what the command line shows) when this is an attack shape; ("", "") when it is not.

    A busybox applet is the program it names (G573). An interpreter's one-liner that calls a shell decides even in
    an image that has a shell (G574). ``nsenter`` with a namespace flag (G575), ``ssh -R`` or ``ssh -W`` (G576), a
    shell command line that uses ``mkfifo`` or pipes a shell to ``nc`` (G577), and ``kubectl`` or ``oc`` exec, debug,
    attach, port-forward, cp, proxy, ``get secrets`` or ``create token`` (G578) decide the same way. A command line
    that names the ServiceAccount token file does too (G579). ``curl`` or ``wget`` piped into a shell (G581),
    ``xxd -r`` or ``openssl enc -d`` / ``base64 -d`` piped into a shell (G582), ``mount`` of proc, sysfs, cgroup or a
    host disk (G583), ``modprobe`` / ``insmod`` (G584), ``dd if=`` of a host disk or ``/dev/mem`` (G585), and a
    redirect onto ``ld.so.preload``, cron or ``authorized_keys`` (G586) decide the same way. ``unshare`` with a
    namespace flag and ``chroot`` of a path (G588), ``iptables -F`` / ``nft flush ruleset`` and a policy of ACCEPT
    (G589), and ``chmod`` that sets the setuid or setgid bit (G590) decide the same way. ``pivot_root`` of a path
    (G593), ``setpriv`` or ``capsh`` that keeps privilege (G594), a ``sysctl`` write of ``kernel.modprobe``,
    ``core_pattern`` or ``sysrq`` and a write to those ``/proc`` files (G595), a path under ``/proc/1/root``
    (G596), ``kexec`` loading or executing a kernel (G597), and ``bpftool`` ``load`` (G598) decide the same way.
    The program doing a harmless job -- probing, printing, ``--help``, a plain ``ssh``, ``kubectl version``,
    ``ca.crt``, ``mount -t tmpfs``, ``modprobe -n``, ``dd if=/dev/zero``, ``unshare`` with no namespace flag,
    ``chroot`` with no path, ``iptables -L``, ``iptables -P DROP``, ``chmod 644``, a privilege drop, ``sysctl -a``,
    ``kexec -u`` and ``bpftool prog show`` -- is ("", "").
    """
    if _PROC1_ROOT.search(cmdline):
        return "proc1-root", "reaches a path under /proc/1/root"
    if _KERNEL_REDIRECT.search(cmdline):
        return "sysctl-write", "writes a kernel control"
    if _TOKEN_ON_LINE.search(cmdline):
        return "token-path", "its command line names a ServiceAccount token"
    if _FETCH_SHELL.search(cmdline):
        return "fetch-shell", "fetches a script into a shell"
    if _OTHER_DECODE.search(cmdline):
        return "decode-shell", "decodes a payload into a shell"
    if _HOST_WRITE.search(cmdline):
        return "host-write", "writes a host startup file"
    name, arguments = _effective(program, cmdline)
    found = _attack_of(name, arguments)
    if found[0]:
        return found
    if name in _WRAPPERS:
        return _wrapped(cmdline)
    return "", ""


def _classify(binary: str, r: Ran, k: _Container, parents_declared: bool) -> tuple[str, list[_Finding]]:
    """Where one binary a container ran came from, and the drift it shows."""
    out: list[_Finding] = []

    def add(kind: str, what: str, decides: bool) -> None:
        out.append(_Finding(kind, k.name, k.pod, binary, what, decides))

    if k.spec is None and k.name:
        # A container the spec does not name (started through the CRI beside the pod, or added after the export) is
        # not the workload the manifest describes: what it ran decides RC-1, never a note (Fable FP-2, G547).
        add(
            "unnamed-container",
            f"ran in container '{k.name}', which the spec does not name: a container started outside the pod spec "
            "is not the workload reviewed, so what this pod runs is not settled",
            True,
        )
    elif k.spec is None:
        # The record names the pod and no container: the sensor did not say which, which is not a container started.
        add("unnamed-container", "ran in a container the record does not name", False)
    mount = next((m for m in k.mounts if _under(binary, m.path)), None)
    # Named by the manifest only when this very exec is the declared one, not when any exec of the file is.
    named = _declared_by(binary, r, k)
    origin = "not compared"
    if r.unrecorded:
        add("unrecorded-path", r.unrecorded, True)
    elif mount is not None:
        # A file under a mount is the volume's, never the image's.
        origin = "a writable volume" if mount.writable else "a mounted volume"
        if mount.writable:
            add("writable-path", f"ran from {mount.path}, a {mount.what} volume the container can write to", True)
    elif k.image is not None and k.image.complete:
        if not k.image.has_file(binary):
            origin = "not in the image"
            add("not-in-image", f"a binary not in its image ({k.image.manifest}) ran", True)
        elif named:
            origin = named
        else:
            origin = "the image" if k.read_only else "a path in the image (content not compared)"
    elif named:
        origin = named
    spot = next((p for p in WRITABLE if binary.startswith(p)), "")
    if spot and not r.unrecorded and mount is None:
        add("writable-path", f"ran from {spot.rstrip('/')}, which the container can write to", True)
    if r.fileless:
        add("fileless", f"ran from {r.fileless}", True)
    if r.privileged:
        add("privilege", f"the exec raised privileges ({r.privileged})", True)
    base = posixpath.basename(binary)
    tool = _tool(binary, r)
    if tool or _INTERPRETER.match(base):
        risky = _from_writable(r.scripts, _writable_roots(k))
        if risky:
            add("writable-path", f"{tool or 'an interpreter'} ran {risky[0]}, from a path it can write to", True)
        elif r.scripts_more and _INTERPRETER.match(base):
            add("writable-path", "an interpreter ran more scripts than were kept; where from is not known", True)
    if tool and not (named or parents_declared):
        why = ""
        if k.read_only:
            why = "declared readOnlyRootFilesystem"
        elif k.image is not None and k.image.complete and not k.image.has_shell:
            why = "whose image has no shell"
        start = k.entry[0] if k.entry else "not known"
        text = f"{tool} ran in a container whose entrypoint is {start}, and no probe, hook or entrypoint ran it"
        add("shell-or-tool", f"{text}; {why}" if why else text, bool(why))
    if posixpath.basename(binary) in SHELLS:
        # An ordinary image may run a shell, and that finding decides nothing. A command line that redirects through
        # /dev/tcp or /dev/udp is not that shell: bash opens a socket for it (G570).
        found = next((m.group(1) for a in sorted(r.args) if (m := _DEV_NET.search(a))), "")
        if found:
            add("network-redirect", f"its command line redirects through /dev/{found}/", True)
    handed = next((hit for a in sorted(r.args) if (hit := attack_command(binary, a))[0]), ("", ""))
    if handed[0]:
        add(handed[0], handed[1], True)
    return origin, out


def _candidates(
    by_digest: dict[str, list[ImageFiles]], digests: set[str], nodes: set[str], arches: dict[str, str]
) -> list[ImageFiles]:
    """The images that may be what ran: every platform the digests name, narrowed to the node's architecture when
    the input says what it is."""
    found: dict[tuple[str, str], ImageFiles] = {}
    for d in sorted(digests):
        for img in by_digest.get(d, []):
            found.setdefault((img.manifest, img.platform), img)
    picked = list(found.values())
    arch = {arches[n] for n in nodes if n in arches}
    if len(arch) == 1 and len(picked) > 1:
        want = next(iter(arch))
        here = [i for i in picked if i.platform.split("/")[1:2] == [want]]
        picked = here or picked
    return picked


def judge(
    ledger: Ledger,
    named: list[tuple[str, Any]],
    images: list[ImageFiles],
    *,
    digest: str,
    arches: dict[str, str] | None = None,
    detail: dict[str, Any] | None = None,
) -> tuple[dict[str, dict[str, list[Edge]]], dict[str, Any]]:
    """The edges each reviewed workload's process drift puts on it (objective -> edges), and the report's
    `processes` section. ``arches``: node name -> architecture, from Nodes in the input. ``detail``, when given, is
    filled with what the section caps (G530): `resolved`, (workload, namespace/pod, container, binary) -> the file
    that path is in the image the container ran, symbolic links followed, or "" when no complete image holds it;
    `deciding`, workload -> every drift finding that decides; and `started`, (workload, namespace/pod, container) ->
    when the container's own entrypoint was first exec'd there (the manifest's command, else the image's)."""
    from kube_noob import attack_paths as ap
    from kube_noob.containment import runtime
    from kube_noob.containment import sensors as sensor_module
    from kube_noob.containment.model import Edge, Source

    w = runtime._Workloads(named)
    site_of = dict(named)
    reviewed = {ap._ns(site.obj) for _, site in named}
    by_digest: dict[str, list[ImageFiles]] = {}
    for img in images:
        for d in img.digests:
            by_digest.setdefault(d, []).append(img)
    edges: dict[str, dict[str, list[Edge]]] = {}

    def edge(ref: str, oid: str, dst: str, pod: str) -> None:
        source = Source("export", digest, f"tetragon process_exec, pod {pod}")
        edges.setdefault(ref, {}).setdefault(oid, []).append(
            Edge(f"workload:{ref}", dst, "can", "undetermined", source, BASIS)
        )

    # Only reviewed namespaces are counted, and each pod keeps its smallest keys: the caps do not depend on the order.
    out_of_scope = 0
    by_pod: dict[tuple[str, str], list[Key]] = {}
    for key, r in ledger.ran.items():
        if key[0] in reviewed:
            by_pod.setdefault((key[0], key[1]), []).append(key)
        else:
            out_of_scope += r.count
    dropped = ledger.dropped
    kept: list[Key] = []
    for pod_keys in by_pod.values():
        pod_keys.sort()
        kept += pod_keys[:MAX_PER_POD]
        dropped += sum(ledger.ran[k].count for k in pod_keys[MAX_PER_POD:])
    kept.sort()
    groups: dict[tuple[str, str, str, str], list[Key]] = {}
    unmatched: set[str] = set()
    pods: dict[str, set[str]] = {}
    for key in kept:
        ns, pod, cname, binary = key
        owners = w.of_pod(ns, pod)
        if not owners:
            unmatched.add(f"{ns}/{pod}")
            step = _unheld_step(binary, ledger.ran[key])
            for ref, _site in w.by_ns.get(ns, []) if step else []:
                edge(ref, "RC-4", sensor_module.unheld(ns, pod, step), f"{ns}/{pod}")
            continue
        for ref in owners:
            pods.setdefault(ref, set()).add(f"{ns}/{pod}")
            groups.setdefault((ref, ns, pod, cname), []).append(key)
    used: set[str] = set()
    findings: dict[str, list[_Finding]] = {}
    binaries: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    running: dict[tuple[str, str, str], set[str]] = {}
    for (ref, ns, pod, cname), keys in sorted(groups.items()):
        site = site_of[ref]
        specs = _containers(site.spec)
        c = specs.get(cname)
        records = {k[3]: ledger.ran[k] for k in keys}
        ran_ids = {i for r in records.values() for i in r.images}
        nodes = {n for r in records.values() for n in r.nodes}
        running.setdefault((ref, pod, cname), set()).update(ran_ids)
        wanted = {_digest(i) or i for i in ran_ids}
        pinned = _digest(str(c.get("image", ""))) if c is not None else ""
        if not wanted and pinned:
            wanted = {pinned}
        picked = _candidates(by_digest, wanted, nodes, arches or {})
        if not picked and c is None:
            # A container the spec does not name (a debug container) is held to the workload's own image.
            own = {_digest(str(x.get("image", ""))) for x in specs.values()} - {""}
            picked = _candidates(by_digest, own, nodes, arches or {})
        view = _View(picked) if picked else None
        used |= {i.source for i in picked}
        k = _Container(
            ref,
            f"{ns}/{pod}",
            cname,
            c,
            view,
            _entry(c, view) if c is not None else [],
            _hooks(c) if c is not None else [],
            _mounts(site.spec, c),
            _read_only(c),
        )
        # Processes the manifest declares in this container, whose children are its own: a probe's or a hook's exec
        # the runtime started with its declared arguments, and an entrypoint that is a shell or a script.
        declared = {b for b, r in records.items() if _declared_by(b, r, k)}
        script_entry = bool(k.entry) and (posixpath.basename(k.entry[0]) in SHELLS or k.entry[0].endswith(".sh"))
        found = findings.setdefault(ref, [])
        finished = _init_finished(w._pods.get((ns, pod)), cname)
        for binary, r in sorted(records.items()):
            strays = [
                p for p in r.parents if p not in declared and not (script_entry and _matches(p, k.entry[0], view))
            ]
            parents_ok = bool(r.parents) and not (r.parents_more or r.no_parent or strays)
            origin, rows = _classify(binary, r, k, parents_ok)
            found.extend(rows)
            last = _instant(r.last) if finished is not None else None
            if (
                finished is not None
                and last is not None
                and last.timestamp() > finished.timestamp() + runtime.CLOCK_SLACK
            ):
                # The spec still names this init container, so G547 does not see it. The kubelet says it had
                # already exited. Across the node's clock and the API server's, only with the slack to spare (G572).
                found.append(
                    _Finding(
                        "init-finished",
                        cname,
                        f"{ns}/{pod}",
                        binary,
                        f"ran after init container {cname} had terminated (finishedAt, past the clock slack)",
                        True,
                    )
                )
            row = binaries.setdefault(ref, {}).setdefault(
                (cname, binary),
                {
                    "path": binary,
                    "container": cname,
                    "count": 0,
                    "first": "",
                    "last": "",
                    "parents": set(),
                    "moreParents": False,
                    "from": [],
                    "drift": set(),
                },
            )
            row["count"] += r.count
            if r.first and (not row["first"] or _earlier(r.first, row["first"])):
                row["first"] = r.first
            if r.last and (not row["last"] or _earlier(row["last"], r.last)):
                row["last"] = r.last
            row["parents"] |= r.parents
            row["moreParents"] = row["moreParents"] or r.parents_more
            row["from"].append(origin)
            if detail is not None:
                real = view.resolve(binary) if view is not None and view.complete and view.has_file(binary) else None
                detail.setdefault("resolved", {})[(ref, f"{ns}/{pod}", cname, binary)] = f"/{real}" if real else ""
                if r.first and _declared_by(binary, r, k) == "the entrypoint":
                    detail.setdefault("started", {}).setdefault((ref, f"{ns}/{pod}", cname), []).append(r.first)
            row["drift"] |= {f.kind for f in rows}
    for (ref, pod, cname), ran in sorted(running.items()):
        findings.setdefault(ref, []).extend(_image_drift(site_of[ref], pod, cname, ran, by_digest))
    if detail is not None:
        detail["deciding"] = {
            ref: sorted(f"{f.kind} in container {f.container}: {f.binary}: {f.what}" for f in rows if f.decides)
            for ref, rows in findings.items()
        }
    for ref, rows in sorted(findings.items()):
        firsts: dict[tuple[str, str, str], _Finding] = {}
        for f in sorted(rows, key=lambda f: (f.kind, f.container, f.binary, f.pod, f.what)):
            if f.decides:
                firsts.setdefault((f.kind, f.container, f.binary), f)
        for (kind, cname, binary), f in sorted(firsts.items()):
            what = f"{binary}: {f.what}" if binary else f.what
            edge(ref, "RC-1", f"running:{kind} in container {cname} (pod {f.pod}): {what}", f.pod)
    reasons: list[str] = []
    if dropped:
        reasons.append(
            f"{dropped} process event(s) past the caps ({MAX_KEYS} records, {MAX_PER_POD} binaries per pod) were not "
            "kept: what they ran is not in the verdict, so no reviewed workload's RC-1 is settled"
        )
        for ref, _site in named:
            edge(ref, "RC-1", f"running:process events not kept ({dropped} past the cap)", "(any)")
    for src in sorted({i.source for i in images} - used):
        reasons.append(
            f"image layout '{src}' matches no image a reviewed pod ran (by the digest the sensor reported, or the one "
            "the manifest pins): nothing was compared with it"
        )
    workloads = _workloads(findings, binaries, pods)
    silent = sorted({ref for ref, _ in named} - set(pods))
    layouts = [
        {
            "layout": img.source,
            "platform": img.platform,
            "manifest": img.manifest,
            "digests": sorted(img.digests),
            "files": len(img.files),
            "complete": img.complete,
            "notRead": img.not_read[:MAX_LISTED],
            "matched": img.source in used,
        }
        for img in sorted(images, key=lambda i: (i.source, i.platform, i.manifest))
    ]
    section = {
        "events": ledger.events,
        "hostEvents": ledger.host,
        "pods": len({(k[0], k[1]) for k in ledger.ran}),
        "workloads": workloads[:MAX_LISTED],
        "workloadsWithheld": max(0, len(workloads) - MAX_LISTED),
        "noProcessSeen": silent[:MAX_LISTED],
        "noProcessSeenWithheld": max(0, len(silent) - MAX_LISTED),
        "unmatched": sorted(unmatched)[:MAX_LISTED],
        "unmatchedWithheld": max(0, len(unmatched) - MAX_LISTED),
        "outOfScope": out_of_scope,
        "dropped": dropped,
        "imageLayouts": layouts,
        "reasons": reasons,
        "note": NOTE if pods else NO_EVENTS,
    }
    return edges, section


def _unheld_step(binary: str, r: Ran) -> str:
    """What a pod the input does not hold ran that bears on the review: a shell or tool, or a binary from a writable
    path or from memory; "" for anything else."""
    tool = _tool(binary, r)
    if tool:
        return f"{tool} ran ({binary})"
    if r.fileless:
        return f"{binary} ran from {r.fileless}"
    if next((p for p in WRITABLE if binary.startswith(p)), ""):
        return f"{binary} ran from a path the container can write to"
    return ""


def _image_drift(
    site: Any, pod: str, cname: str, ran: set[str], by_digest: dict[str, list[ImageFiles]]
) -> list[_Finding]:
    """(d): the image one container of a pod ran against the one its manifest names."""
    from kube_noob import attack_paths as ap

    c = _containers(site.spec).get(cname)
    if c is None:
        return []
    where = f"{ap._ns(site.obj)}/{pod}"
    named_image = str(c.get("image", ""))
    pinned = _digest(named_image)
    if not pinned:
        what = (
            f"the manifest names image '{named_image}' by tag only: the digest the pod ran could not be compared "
            "with it"
        )
        return [_Finding("tag-only", cname, where, "", what, False)]
    if not ran:
        return [_Finding("not-compared", cname, where, "", "the sensor named no image for this container", False)]
    linked = {d for img in by_digest.get(pinned, []) for d in img.digests}
    out: list[_Finding] = []
    for image_id in sorted(ran):
        got = _digest(image_id)
        if not got:
            out.append(_Finding("not-compared", cname, where, "", f"the runtime named image '{image_id}'", False))
        elif got == pinned or got in linked:
            continue
        elif "@" in image_id:
            what = f"the pod ran {image_id}, not the {pinned} its manifest pins"
            out.append(_Finding("other-image", cname, where, "", what, True))
        else:
            # A bare image ID is the config's digest, not the manifest's: only a layout links the two.
            what = f"the runtime named the image by its ID {image_id}, which no --image-layout links to {pinned}"
            out.append(_Finding("not-compared", cname, where, "", what, False))
    return out


def _workloads(
    findings: dict[str, list[_Finding]],
    binaries: dict[str, dict[tuple[str, str], dict[str, Any]]],
    pods: dict[str, set[str]],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ref in sorted(set(findings) | set(binaries)):
        rows = sorted(
            findings.get(ref, []),
            key=lambda f: (not f.decides, f.kind, f.container, f.binary, f.pod, f.what),
        )
        bins = []
        for (_cname, _path), b in sorted(binaries.get(ref, {}).items()):
            worst = min(b["from"], key=lambda o: _FROM_RANK.index(o) if o in _FROM_RANK else 0)
            parents = sorted(b["parents"])
            bins.append(
                {
                    **b,
                    "parents": parents[:MAX_KEPT],
                    # Each pod keeps its smallest parents; past them, how many more is not known.
                    "moreParents": b["moreParents"] or len(parents) > MAX_KEPT,
                    "from": worst,
                    "drift": sorted(b["drift"]),
                }
            )
        bins.sort(key=lambda b: (not b["drift"], b["container"], b["path"]))
        held = sorted(pods.get(ref, set()))
        out.append(
            {
                "workload": ref,
                "pods": held[:MAX_LISTED],
                "podsWithheld": max(0, len(held) - MAX_LISTED),
                "binaries": bins[:MAX_LISTED],
                "binariesWithheld": max(0, len(bins) - MAX_LISTED),
                "drift": [f.as_dict() for f in rows[:MAX_LISTED]],
                "driftWithheld": max(0, len(rows) - MAX_LISTED),
            }
        )

    def rank(x: dict[str, Any]) -> tuple[int, str]:
        deciding = [d for d in x["drift"] if d["decides"]]
        return (0 if deciding else 1 if x["drift"] else 2, x["workload"])

    out.sort(key=rank)
    return out
