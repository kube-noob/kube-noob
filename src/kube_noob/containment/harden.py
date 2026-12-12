"""Runtime profile synthesis: `posture harden` (G530).

From what a sensor recorded each reviewed workload's containers doing, over a window the sensor was shown to be
watching, two kinds of hardening file are proposed. kube-noob writes them and applies nothing.

- A **seccomp profile** per container (a Localhost profile: the JSON of opencontainers/runtime-spec config-linux.md,
  `seccomp`), allowing the syscalls recorded for it and logging (`--profile-mode log`, the default) or refusing
  (`--profile-mode enforce`) every other.
- An **executable allowlist** per container: a Tetragon TracingPolicyNamespaced in monitor form (no action at all),
  which posts an event for an exec of any file that is not one the container ran in the window. It is written with
  `containment.tripwires`' dumper and parse-back guard, and scoped by its rules.

What holds it up:

- **No recording, no profile.** A profile is written only from Tetragon raw_syscalls sys_enter events of a policy the
  operator named as the recorder (`--syscall-policy`): Falco's `evt.type` names one call per alert, which is not a
  recording, and a tracepoint policy nobody vouched for may carry a selector.
- **A witnessed window only.** Every node the workload's pods run on showed the canary (G513) after the collection,
  the sensor file records no loss on them, every exported pod shows the container, and no line of the file went
  unread.
- **A window that holds a detection teaches nothing.** A workload with an alert in the file gets no profile: a
  profile learned from it would allow what was detected.
- **Not gated on the verdict.** A profile narrows what a container may ask of the kernel whatever its verdict is, so
  a workload that is not contained is not left out for that. What is required is complete evidence. (The recorder's
  own events are TracingPolicy events, which `posture contain` reads as detections: a verdict computed over the same
  file would never be `contained`.)

Sources, read at the commits named: opencontainers/runtime-spec daf62c303ae60555e30974117c51e54a74cc54d7
(config-linux.md, Seccomp), seccomp/libseccomp eb588ebdb9f4a8d418cef7c6d72048d5c3563ac9 (src/syscalls.csv, src/db.c),
opencontainers/runc f3608812ea7ad02d3763eb28698b8ccaf9f80c66 (libcontainer/standard_init_linux.go,
libcontainer/seccomp/seccomp_linux.go) and cilium/tetragon b99e24ee6f7e313d2e9c1166dc12599b978ffccd.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime
from typing import Any

import yaml

from kube_noob import attack_paths as ap
from kube_noob import sanitize
from kube_noob.containment import canary as canary_module
from kube_noob.containment import network, processes, runtime, tripwires
from kube_noob.containment import syscalls as syscall_module
from kube_noob.containment.sensors import SensorLog
from kube_noob.errors import ConfigError, KubeNoobError

SCHEMA = "kube-noob/runtime-profiles v1"
MODES = ("log", "enforce")
#: Log first: an unlisted call is logged and runs, so nothing breaks. `enforce` only when asked for by name.
DEFAULT_MODE = "log"
#: The profile's default action per mode (runtime-spec config-linux.md, `defaultAction`; SCMP_ACT_ERRNO without
#: `defaultErrnoRet` returns EPERM: "The default is `EPERM`").
DEFAULT_ACTION = {"log": "SCMP_ACT_LOG", "enforce": "SCMP_ACT_ERRNO"}
ALLOW = "SCMP_ACT_ALLOW"
#: Where a Localhost profile is looked for on a node, below the kubelet's root directory.
KUBELET_SECCOMP_DIR = "/var/lib/kubelet/seccomp"
#: The directory, below the kubelet's seccomp directory, every profile is written under.
PROFILE_ROOT = "kube-noob"
EXEC_FILE = "exec-allowlist.yaml"
PLAN_FILE = "kube-noob-profiles.json"
#: The hook the allowlist watches: every exec passes it, and its `linux_binprm` argument is the file the kernel
#: opened, symbolic links followed (bpf/process/types/basic.h: `bprm->file`'s f_path;
#: examples/tracingpolicy/security_bprm_check.yaml).
EXEC_HOOK = "security_bprm_check"
#: Paths one allowlist may hold, and how long one may be. 144 bytes is what a string match holds on every kernel
#: Tetragon supports (pkg/selectors/selectors.go ArgStringSelectorValue: stringMapSize5 - 1 before Linux 5.4).
MAX_PATHS = 128
MAX_PATH_BYTES = 144
_PATH = re.compile(r"^/[A-Za-z0-9._+@/-]{1,143}\Z")
_CONTAINER = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
#: runc loads the filter before it execs the container's process (libcontainer/standard_init_linux.go: InitSeccomp
#: comes before system.Exec on both the NoNewPrivileges path and the other), so an enforcing profile that allows
#: neither call never lets the entrypoint start.
_EXEC_CALLS = frozenset({"execve", "execveat"})

#: The shortest recording a profile is written from, per pod: ten minutes, with the canary inside it (rt34 H2). A
#: kube-noob number, not a measured one: long enough that one event is not a recording, and no claim that it is
#: long enough for the workload.
MIN_SPAN_SECONDS = 600
#: What `runc init` itself calls between loading the filter and exec'ing the container's process, by reading
#: opencontainers/runc at f3608812ea7ad02d3763eb28698b8ccaf9f80c66 -- not by tracing it. The filter is loaded at
#: libcontainer/standard_init_linux.go:199 (no_new_privs off: then finalizeNamespace and everything after it runs
#: under the filter) or :247 (no_new_privs on: only the tail does); the floor is the union of both. Each entry: the
#: call, and where runc makes it. An enforcing profile always allows these (rt34 H1); a name the ABI does not have
#: is left out. The last group is the Go runtime's own, which no line of runc names: runc init is a Go program, and
#: its scheduler, garbage collector, signal handling and file descriptors make these whenever they need to.
RUNC_FLOOR: tuple[tuple[str, str], ...] = (
    ("close_range", "libcontainer/utils/utils_unix.go:79 CloseExecFrom (init_linux.go:304), and UnsafeCloseFrom"),
    ("fcntl", "libcontainer/utils/utils_unix.go:23 the close_range probe; the fallback loop marks each fd"),
    ("getdents64", "libcontainer/utils/utils_unix.go fdRangeFrom, the fallback when close_range fails"),
    ("chdir", "libcontainer/init_linux.go:314 and :353 finalizeNamespace"),
    ("capget", "libcontainer/init_linux.go:336 capabilities.New (moby/sys/capability capability_linux.go:395)"),
    ("capset", "libcontainer/init_linux.go:341 ApplyBoundingSet and ApplyCaps (capability_linux.go:414)"),
    (
        "prctl",
        "internal/linux/linux.go:133 and :142 keep-caps; internal/sys/linux.go:40 and :49 pdeath; the bounding set",
    ),
    ("fstat", "libcontainer/init_linux.go:521 fixStdioPermissions"),
    ("fchown", "libcontainer/init_linux.go fixStdioPermissions, when stdio is not the container user's"),
    ("setgroups", "libcontainer/init_linux.go:495 setupUser"),
    ("setgid", "libcontainer/init_linux.go:500 setupUser"),
    ("setuid", "libcontainer/init_linux.go:506 setupUser"),
    ("getcwd", "libcontainer/init_linux.go:273 verifyCwd"),
    ("getppid", "libcontainer/standard_init_linux.go:231"),
    ("getpid", "libcontainer/standard_init_linux.go:232 and :290"),
    ("kill", "libcontainer/standard_init_linux.go:232, when the parent died"),
    ("newfstatat", "libcontainer/standard_init_linux.go:236 exec.LookPath"),
    ("stat", "libcontainer/standard_init_linux.go:236 exec.LookPath, where the ABI has stat"),
    ("faccessat", "libcontainer/standard_init_linux.go:236 exec.LookPath"),
    ("faccessat2", "libcontainer/standard_init_linux.go:236 exec.LookPath"),
    ("access", "libcontainer/standard_init_linux.go:236 exec.LookPath, where the ABI has access"),
    ("openat", "libcontainer/standard_init_linux.go:269 pathrs.Reopen of the exec fifo; init_linux.go:479 setgroups"),
    ("openat2", "libcontainer/standard_init_linux.go:269 pathrs.Reopen; init_linux.go:479 pathrs.ProcSelfOpen"),
    ("readlinkat", "internal/linux/linux.go:98, pathrs checking what it opened"),
    ("fstatfs", "pathrs checking that /proc is procfs"),
    ("statfs", "pathrs checking that /proc is procfs"),
    ("read", "libcontainer/init_linux.go:479 the setgroups file; init_linux.go:464 readSync"),
    ("write", "libcontainer/standard_init_linux.go:274 the exec fifo; init_linux.go:460 writeSyncArg"),
    ("sendmsg", "libcontainer/init_linux.go:460 writeSyncArg passes the seccomp fd"),
    ("close", "libcontainer/standard_init_linux.go:259, :263, :283, :284; init_linux.go:449"),
    ("execve", "internal/linux/linux.go:20, from libcontainer/standard_init_linux.go:310"),
    *(
        (name, "the Go runtime under runc init (scheduler, memory, signals, threads, the poller)")
        for name in (
            "futex",
            "rt_sigreturn",
            "rt_sigprocmask",
            "rt_sigaction",
            "sigaltstack",
            "mmap",
            "munmap",
            "mprotect",
            "madvise",
            "brk",
            "nanosleep",
            "clock_nanosleep",
            "clock_gettime",
            "sched_yield",
            "sched_getaffinity",
            "clone",
            "clone3",
            "set_robust_list",
            "rseq",
            "gettid",
            "tgkill",
            "tkill",
            "getrandom",
            "epoll_create1",
            "epoll_ctl",
            "epoll_pwait",
            "epoll_wait",
            "pipe2",
            "restart_syscall",
            "exit",
            "exit_group",
        )
    ),
)
RUNC_ONLY = (
    "an enforcing profile was derived for runc only (its init, read at f3608812): crun, a CRI-O conmon set-up, "
    "gVisor and Kata make other calls between loading the filter and starting the container"
)
_PATH_TOO_LONG = "a path component of its profile would be longer than 255 bytes"

PREREQUISITES = (
    f"a Localhost profile is a file on the node: copy each seccomp/ file to every node its pods can run on, under "
    f"the kubelet's seccomp directory ({KUBELET_SECCOMP_DIR} unless the kubelet's root directory was moved), keeping "
    "its path; a pod on a node that lacks the file does not start",
    "then name it in the container's securityContext.seccompProfile (type Localhost, localhostProfile: the path "
    "shown for it); kube-noob does not edit the manifest",
    "SCMP_ACT_LOG needs Linux 4.14 or later and `log` in /proc/sys/kernel/seccomp/actions_logged; the calls it "
    "logs are in the node's audit log, or its kernel log where auditd does not run",
    "the fields written (defaultAction, architectures, syscalls[].names, syscalls[].action) are the runtime-spec's; "
    "a runtime that reads another profile format must accept those",
    "the executable allowlist needs Tetragon's TracingPolicyNamespaced CRD and large BPF programs (Linux 5.3 or "
    "later) for the linux_binprm argument",
)
LIMITS = (
    "a profile is what the window recorded and nothing else: a call the container makes only on a rare path (an "
    "error, a signal, a log rotation, shutdown, a load it did not see) is not in it, and under --profile-mode "
    "enforce that call fails with EPERM. Run the log-mode profile first and read what it logs",
    "under enforce, the calls runc's init makes between loading the filter and starting the container are always "
    "allowed (a list read from runc's source, not traced), and the container's own start must be inside the "
    "recording; " + RUNC_ONLY,
    f"a recording shorter than {MIN_SPAN_SECONDS // 60} minutes in a pod, one that does not hold the canary, one "
    "with an event that has no time, or one that ended before the collection, gets no profile",
    "a shell or a debug session started in the container later (kubectl exec) is held to the same profile",
    "every architecture of the node's family is listed, so a 32-bit call of a listed name is allowed, as in the "
    "runtime's default profile; a profile is per node architecture and per image: regenerate it for a new image",
    "the canary's own no-op (`sh -c :`) ran in a container of each node, so that container's files include what a "
    "shell needs",
    "the allowlist compares the file the kernel opened: a script's interpreter is checked as its own file, so one "
    "that never ran under its own name in the window is reported",
)


_NO_PODS = "the input holds no pod of it on a node, so there is no pod the recording can be held to"


def _safe(text: str) -> str:
    return tripwires._safe(text)


def seccomp_profile(names: set[str], abi: str, mode: str) -> dict[str, Any]:
    return {
        "defaultAction": DEFAULT_ACTION[mode],
        "architectures": list(syscall_module.ARCHITECTURES[abi]),
        "syscalls": [{"names": sorted(names), "action": ALLOW}],
    }


def validate_seccomp(profile: dict[str, Any], abi: str, mode: str) -> list[str]:
    """Every reason this is not a profile kube-noob may write. Structural, against runtime-spec config-linux.md's
    `seccomp` (the fields, their types, the action and architecture constants) and the vendored syscall table; no
    runtime is asked to load it."""
    problems: list[str] = []
    if set(profile) != {"defaultAction", "architectures", "syscalls"}:
        problems.append("the profile's fields are not exactly defaultAction, architectures and syscalls")
    if profile.get("defaultAction") != DEFAULT_ACTION.get(mode):
        problems.append(f"defaultAction is not {DEFAULT_ACTION.get(mode)} for mode {mode}")
    if profile.get("architectures") != list(syscall_module.ARCHITECTURES.get(abi, ())) or not profile.get(
        "architectures"
    ):
        problems.append(f"architectures are not those of {abi}")
    rules = profile.get("syscalls")
    if not (isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], dict)):
        return [*problems, "syscalls is not one rule"]
    rule = rules[0]
    names = rule.get("names")
    if set(rule) != {"names", "action"} or rule.get("action") != ALLOW:
        problems.append("the rule is not names and action SCMP_ACT_ALLOW")
    if not isinstance(names, list) or not names or any(not isinstance(n, str) for n in names):
        return [*problems, "names is not a non-empty list of strings (the spec: at least one entry)"]
    if names != sorted(set(names)):
        problems.append("names are not sorted and unique")
    known = syscall_module.names(abi)
    unknown = [n for n in names if n not in known or not syscall_module.NAME.match(n)]
    if unknown:
        problems.append(f"{_safe(unknown[0])} is not a syscall of {abi}")
    if mode == "enforce" and not (_EXEC_CALLS & set(names)):
        problems.append("an enforcing profile allows neither execve nor execveat, so the entrypoint could not start")
    return problems


def _tops(owners: list[str], belongs: dict[str, set[str]]) -> set[str]:
    """The workloads a profile is written for, from the workloads a pod belongs to: a ReplicaSet's or a Pod's
    controller in the input, else itself."""
    out: set[str] = set()
    for o in owners:
        above = {t for t in belongs.get(o, set()) if not belongs.get(t)}
        out |= above or ({o} if not belongs.get(o) else set())
    return out


def _allowlist_policy(
    ref: str,
    ident: tuple[str, str, str],
    container: str,
    scope: dict[str, Any],
    paths: list[str],
    digests: dict[str, str],
    window: str,
) -> dict[str, Any]:
    from kube_noob import __version__

    kind, ns, name = ident
    pname = tripwires._policy_name("exec-allowlist", kind, f"{name}-{container}")
    sel = tripwires._shown(scope["podSelector"]["matchLabels"])
    notes = {
        "generated-by": f"kube-noob {__version__} runtime profile synthesis",
        "input-digest": f"sha256:{digests['input']}",
        "sensor-events-digest": f"sha256:{digests['sensor']}",
        "workload": ref,
        "container": container,
        "template": "exec-allowlist",
        "mode": "monitor",
        "window": window,
        "trigger": f"an exec in container {container} of a file that is not one of the {len(paths)} path(s) the "
        "container ran in the window, compared as the file the kernel opened (symbolic links followed)",
        "confirm-mode": tripwires._CONFIRM_MODE,
        "scope": f"TracingPolicyNamespaced in namespace {ns}, podSelector {sel} (from {scope['origin']}), container "
        f"{container}; no host processes, no other namespace; {tripwires._SCOPE_CHECKED}",
        "validate-scope": f"kubectl get pods -n {ns} -l {sel}",
        "action": "none: a match is posted as an event, and nothing is killed or refused. kube-noob writes no "
        "enforcing form of this policy",
        "kills-process": "no: this file carries no Sigkill",
        "prevents-operation": "no: this file carries no Override",
        "prerequisites": PREREQUISITES[4]
        + "; Tetragon's OCI runtime hooks, without which a namespaced policy is applied best-effort and a "
        "container's first processes can run before it applies",
        "false-positive-risks": "a binary the container runs only on a path the window did not see; a script's "
        "interpreter, checked as its own file; a new image whose files moved; a binary under a volume",
        "rollback": f"kubectl delete tracingpoliciesnamespaced.cilium.io {pname} -n {ns}",
    }
    return {
        "apiVersion": tripwires.TP_API_VERSION,
        "kind": tripwires.TP_KIND,
        "metadata": {
            "name": pname,
            "namespace": ns,
            "annotations": {tripwires.ANNOTATION + k: v for k, v in notes.items()},
        },
        "spec": {
            "podSelector": copy.deepcopy(scope["podSelector"]),
            "containerSelector": {"matchExpressions": [{"key": "name", "operator": "In", "values": [container]}]},
            "options": [dict(tripwires._MULTI_OFF), {"name": "policy-mode", "value": "monitor"}],
            "kprobes": [
                {
                    "call": EXEC_HOOK,
                    "syscall": False,
                    "args": [{"index": 0, "type": "linux_binprm"}],
                    "selectors": [{"matchArgs": [{"index": 0, "operator": "NotEqual", "values": list(paths)}]}],
                }
            ],
        },
    }


def validate_allowlist(policy: dict[str, Any]) -> list[str]:
    """Every reason this is not an allowlist kube-noob may write: `tripwires.validate_policy` (the vendored schema,
    the kind, the namespace, the scope, the mode), and what makes it monitor-only and this container's alone."""
    problems = tripwires.validate_policy(policy, verdict=False)
    spec: dict[str, Any] = policy["spec"] if isinstance(policy.get("spec"), dict) else {}
    modes = [
        o.get("value") for o in spec.get("options") or [] if isinstance(o, dict) and o.get("name") == "policy-mode"
    ]
    if modes != ["monitor"]:
        problems.append("an executable allowlist is written in monitor mode only")
    probes = [p for p in spec.get("kprobes") or [] if isinstance(p, dict)]
    if any("matchActions" in sel for p in probes for sel in p.get("selectors") or [] if isinstance(sel, dict)):
        problems.append("an executable allowlist carries no action of any kind")
    if [p.get("call") for p in probes] != [EXEC_HOOK]:
        problems.append(f"an executable allowlist is one hook on {EXEC_HOOK}")
    wanted = spec.get("containerSelector")
    exprs = wanted.get("matchExpressions") if isinstance(wanted, dict) else None
    if not (
        isinstance(exprs, list)
        and len(exprs) == 1
        and exprs[0].get("key") == "name"
        and exprs[0].get("operator") == "In"
        and len(exprs[0].get("values") or []) == 1
    ):
        problems.append("spec.containerSelector does not select one container by name")
    for p in probes:
        for sel in p.get("selectors") or [{}]:
            args = sel.get("matchArgs") if isinstance(sel, dict) else None
            arg = args[0] if isinstance(args, list) and len(args) == 1 and isinstance(args[0], dict) else {}
            values = arg.get("values")
            if not (isinstance(values, list) and values and arg.get("operator") == "NotEqual"):
                problems.append("the hook has no NotEqual list of paths: it would post every exec, or none")
            elif any(not (isinstance(v, str) and _PATH.match(v)) for v in values) or len(values) > MAX_PATHS:
                problems.append("a path in the list is not a plain absolute path, or there are too many")
    return problems


def compile_profiles(
    docs: list[Any],
    log: SensorLog,
    images: list[Any] | None = None,
    *,
    canary: str | None = None,
    collected_at: str | None = None,
    mode: str = DEFAULT_MODE,
    syscall_policies: tuple[str, ...] = (),
) -> dict[str, Any]:
    """The plan: every profile that may be proposed, and for every reviewed workload and container that gets none,
    why. Nothing is written here and nothing is applied anywhere."""
    if mode not in MODES:
        raise ConfigError(f"--profile-mode is one of {', '.join(MODES)}")
    # A policy's name as the sensor reader names its alerts: surrounding whitespace is not part of it.
    syscall_policies = tuple(dict.fromkeys(p.strip() for p in syscall_policies if p.strip()))
    since: datetime | None = None
    if canary is not None:
        canary_module.check(canary)
        if not collected_at:
            raise ConfigError(
                "a canary counts from when the manifests were collected: give --collected-at with --canary, so one "
                "from an older run of the sensor is not counted"
            )
        since = runtime.parse_time(collected_at)
    digest = tripwires.canonical_digest(docs)
    data = [d for d in docs if isinstance(d, dict)]
    every = ap._sites(ap.Inventory.from_documents(data), owned=True)
    named = sorted(zip(network._refs(every), every, strict=True), key=lambda rs: rs[0])
    belongs = tripwires._belonging(named)
    w = runtime._Workloads(named)
    placed = canary_module.placement(named)
    witnessed: set[tuple[str, str]] = set()
    #: pod -> when the canary was seen on that pod's node.
    canary_at: dict[tuple[str, str], list[str]] = {}
    if canary is not None and since is not None:
        witnessed, sightings, _skipped = canary_module.seen_on(log, placed, canary, since)
        for (pns, ppod), (node, runtime_class, _first) in placed.pods.items():
            where = canary_module.shown((node, runtime_class))
            canary_at[(pns, ppod)] = sorted(x["at"] for x in sightings if x["node"] == where)
    handlers = {
        str(d["metadata"].get("name")): d.get("handler")
        for d in data
        if d.get("kind") == "RuntimeClass" and isinstance(d.get("metadata"), dict)
    }
    pod_specs = {
        (ap._ns(site.obj), ap._name(site.obj)): site.spec for _ref, site in named if site.obj.get("kind") == "Pod"
    }
    all_nodes = {key[0] for on in placed.keys.values() for key in on}

    # ---- what stops everything: evidence that cannot be placed says nothing about which workload it concerns.
    everything: list[str] = []
    if canary is None:
        everything.append(
            "no canary was given (--canary NONCE --collected-at TIME): nothing shows the sensor was watching any "
            "node, so no window is witnessed"
        )
    if log.unread:
        everything.append(
            f"{log.unread} line(s) of the sensor file could not be read: what they recorded is missing, not absent"
        )
    unplaced = sum(1 for a in log.alerts if not (a.pod and a.ns))
    if unplaced:
        everything.append(
            f"{unplaced} alert(s) in the sensor file name no pod (or a process on the node itself): which workload "
            "they concern cannot be told, and a profile learned beside a detection would allow it"
        )
    stray = sorted(n for n in log.lost_nodes if n not in all_nodes)
    if stray:
        everything.append(
            "the sensor dropped events on "
            + ", ".join(_safe(n) if n else "a node it does not name" for n in stray[:5])
            + ", which is no node the input places a reviewed pod on: whose events were lost cannot be told"
        )
    if log.syscalls.dropped:
        everything.append(f"{log.syscalls.dropped} syscall record(s) past the cap were not kept")
    seccomp_stop: list[str] = []
    for name in syscall_policies:
        if log.syscalls.other.get(name):
            seccomp_stop.append(
                f"the policy {_safe(name)}, named as the syscall recorder, also wrote {log.syscalls.other[name]} "
                "tracepoint event(s) that are not raw_syscalls sys_enter records: it is not only a recorder"
            )
    unnamed = {p: sum(s.events for s in per.values()) for p, per in log.syscalls.by_policy.items()}
    unvouched = {p: n for p, n in sorted(unnamed.items()) if p not in syscall_policies}

    # ---- detections, by workload: an alert that is not the recorder's own record.
    detected: dict[str, int] = {}
    detected_ns: dict[str, int] = {}
    #: workload -> policies not named as the recorder whose raw_syscalls events are among its alerts.
    maybe_recorder: dict[str, set[str]] = {}
    for a in log.alerts:
        if not (a.pod and a.ns):
            continue
        if a.sensor == "tetragon" and a.severity == "process_tracepoint" and a.rule in syscall_policies:
            continue  # the recording itself; a named policy that wrote anything else stops every profile above
        if a.quiet and a.access is None and a.primitive is None:
            continue
        owners = _tops(w.of_pod(a.ns, a.pod), belongs)
        if not owners:
            detected_ns[a.ns] = detected_ns.get(a.ns, 0) + 1
        for ref in owners:
            detected[ref] = detected.get(ref, 0) + 1
            if a.sensor == "tetragon" and a.severity == "process_tracepoint" and a.rule in unvouched:
                maybe_recorder.setdefault(ref, set()).add(a.rule)

    # ---- the pods of each workload the input holds on a node, and what was recorded for each container.
    pods_of: dict[str, set[tuple[str, str]]] = {}
    for ns, pod in placed.pods:
        for ref in _tops(w.of_pod(ns, pod), belongs):
            pods_of.setdefault(ref, set()).add((ns, pod))
    recorded: dict[tuple[str, str], dict[tuple[str, str], syscall_module.Seen]] = {}
    unplaced_calls: dict[str, int] = {}
    for name in syscall_policies:
        for (ns, pod, cname), seen in log.syscalls.by_policy.get(name, {}).items():
            for ref in _tops(w.of_pod(ns, pod), belongs) if ns and pod else ():
                if not cname:
                    unplaced_calls[ref] = unplaced_calls.get(ref, 0) + seen.events
                else:
                    recorded.setdefault((ref, cname), {}).setdefault((ns, pod), syscall_module.Seen())
                    _merge(recorded[(ref, cname)][(ns, pod)], seen)
    detail: dict[str, Any] = {}
    _edges, ran = processes.judge(
        log.processes, named, list(images or []), digest=log.digest, arches=_arches(data), detail=detail
    )
    resolved: dict[tuple[str, str, str, str], str] = detail.get("resolved", {})
    deciding: dict[str, list[str]] = detail.get("deciding", {})
    started: dict[tuple[str, str, str], list[str]] = detail.get("started", {})

    digests = {"input": digest, "sensor": log.digest}
    seccomp: list[dict[str, Any]] = []
    allowlists: list[dict[str, Any]] = []
    not_generated: list[dict[str, str]] = []

    def no(ref: str, kind: str, reason: str, container: str = "") -> None:
        not_generated.append(
            {"workload": ref, **({"container": container} if container else {}), "profile": kind, "reason": reason}
        )

    twice = {site.ref for ref, site in named if ref != site.ref and "[" not in site.ref}
    for ref, site in named:
        if belongs[ref]:
            continue  # a ReplicaSet or Pod of a controller in the input: the controller's profile is its
        ident, why = tripwires._identity(ref, site)
        if ident is not None and site.ref in twice:
            # Every copy, not only the second: which of them was reviewed, and whose pods these are, is not known.
            ident, why = None, "the input holds two objects of this name, so which one was reviewed is not known"
        if ident is None:
            no(ref, "both", why)
            continue
        kind, ns, name = ident
        why = _unwitnessed(ref, placed, witnessed, log, canary)
        if not why and everything:
            why = "the evidence as a whole is not complete (see refused)"
        if not why and (detected.get(ref) or detected_ns.get(ns)):
            n = detected.get(ref, 0) + detected_ns.get(ns, 0)
            why = (
                f"the sensor file holds {n} alert(s) about its pods or about a pod of its namespace the input does "
                "not hold: a profile learned from a window with a detection in it would allow what was detected"
            )
            if maybe_recorder.get(ref):
                why += (
                    f". Some are raw_syscalls events of {', '.join(_safe(p) for p in sorted(maybe_recorder[ref])[:3])}"
                    ": no policy was named as the syscall recorder for them, and one nobody vouched for is read as a "
                    "detection (--syscall-policy NAME)"
                )
        if why:
            no(ref, "both", why)
            continue
        on = sorted(canary_module.shown(k) for k in placed.keys[ref])
        pods = sorted(pods_of.get(ref, set()))
        containers = _names(site.spec, ("initContainers", "containers"))
        # A container that runs in its pods and is not in the reviewed manifest (a mesh's sidecar, a debug
        # container) is listed, never passed over (rt34 L4).
        beside = set(_names(site.spec, ("ephemeralContainers",)))
        for held in pods:
            beside |= set(_names(pod_specs.get(held, {}), ("initContainers", "containers", "ephemeralContainers")))
        beside |= {c for (r, c) in recorded if r == ref} | {c for (r, _p, c, _b) in resolved if r == ref and c}
        for extra in sorted(beside - set(containers)):
            no(
                ref,
                "both",
                "not in the reviewed manifest: it runs in the workload's pods, and nobody reviewed it",
                _safe(extra),
            )
        runtime_problem = _not_runc(site.spec, placed.keys[ref], handlers)
        others = [(r, o) for r, o in named if r != ref and ref not in belongs[r]]
        scope, scope_why = tripwires._scope(ref, kind, ns, site, others)
        for cname in containers:
            if not _CONTAINER.match(cname):
                no(ref, "both", "its name is not a plain container name, so kube-noob will not write it", _safe(cname))
                continue
            # ------------------------------------------------------------------------------- the seccomp profile
            why, built = _seccomp_for(
                cname,
                pods,
                recorded.get((ref, cname), {}),
                log,
                mode,
                syscall_policies,
                unvouched,
                since=since,
                canary_at=canary_at,
                started={pod: t for (r, pod, c), t in started.items() if r == ref and c == cname},
                runtime_problem=runtime_problem,
            )
            parts = (ns, f"{kind.lower()}-{name}", f"{cname}.json")
            if not why and any(len(part.encode()) > 255 for part in parts):
                why = f"{_PATH_TOO_LONG}, which no filesystem holds: give the workload a shorter name"
            if not why and seccomp_stop:
                why = seccomp_stop[0]
            if not why and unplaced_calls.get(ref):
                why = (
                    f"{unplaced_calls[ref]} recorded call(s) in its pods name no container: which container made "
                    "them cannot be told"
                )
            if why or built is None:
                no(ref, "seccomp", why, cname)
            else:
                profile, abi, info = built
                problems = validate_seccomp(profile, abi, mode)
                if problems and mode == "enforce" and problems == [p for p in problems if "execve" in p]:
                    no(ref, "seccomp", f"{problems[0]}: the window did not record the container starting", cname)
                elif problems:
                    raise KubeNoobError(f"a generated seccomp profile failed its own validation: {problems[0]}")
                else:
                    path = f"{PROFILE_ROOT}/{ns}/{kind.lower()}-{name}/{cname}.json"
                    text = seccomp_text(profile)
                    seccomp.append(
                        {
                            "workload": ref,
                            "container": cname,
                            "file": f"seccomp/{path}",
                            "localhostProfile": path,
                            "abi": abi,
                            "nodes": on,
                            **info,
                            "sha256": hashlib.sha256(text.encode()).hexdigest(),
                            "profile": profile,
                        }
                    )
            # --------------------------------------------------------------------------- the executable allowlist
            why, paths, span = _allowlist_for(ref, cname, pods, resolved, deciding, ran, bool(images))
            if not why and scope is None:
                why = scope_why
            if why or scope is None:
                no(ref, "exec-allowlist", why, cname)
                continue
            policy = _allowlist_policy(ref, ident, cname, scope, paths, digests, span)
            problems = validate_allowlist(policy)
            if problems:
                raise KubeNoobError(f"a generated executable allowlist failed its own validation: {problems[0]}")
            allowlists.append({"workload": ref, "container": cname, "template": "exec-allowlist", "policy": policy})

    firsts = sorted((s["window"]["first"] for s in seccomp), key=_when)
    lasts = sorted((s["window"]["last"] for s in seccomp), key=_when)
    plan: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": mode,
        "defaultAction": DEFAULT_ACTION[mode],
        "inputDigest": digest,
        "sensorEventsDigest": log.digest,
        "imageLayouts": sorted({str(i.manifest) for i in images or []}),
        "window": {
            "canary": canary,
            "collectedAt": since.isoformat() if since is not None else None,
            "nodesWitnessed": sorted(canary_module.shown(k) for k in witnessed),
            "firstSyscallEvent": firsts[0] if firsts else None,
            "lastSyscallEvent": lasts[-1] if lasts else None,
            "sensorLines": log.lines,
        },
        "syscallPolicies": list(syscall_policies),
        "tracepointPoliciesNotNamed": [{"policy": p, "events": n} for p, n in unvouched.items()][:50],
        "refused": everything,
        "seccomp": seccomp,
        "execAllowlist": allowlists,
        "notGenerated": not_generated,
        "prerequisites": list(PREREQUISITES),
        "limits": list(LIMITS),
        "summary": {
            "proposed": len(seccomp) + len(allowlists),
            "seccompProfiles": len(seccomp),
            "execAllowlists": len(allowlists),
            "notGenerated": len(not_generated),
            "containersNotGenerated": len({(n["workload"], n.get("container", "")) for n in not_generated}),
        },
        "minimumSpanSeconds": MIN_SPAN_SECONDS,
        "applied": False,
        "note": "written and never applied: kube-noob applies nothing and contacts no cluster",
    }
    plan["header"] = header(plan)
    return plan


def _when(text: str) -> datetime:
    found = syscall_module.instant(text)
    if found is None:  # every time kept in a plan was read as an instant first
        raise KubeNoobError("a recording's time is not an instant, refused")
    return found


def _names(spec: Any, keys: tuple[str, ...]) -> list[str]:
    spec = spec if isinstance(spec, dict) else {}
    return [str(c.get("name", "")) for k in keys for c in spec.get(k) or [] if isinstance(c, dict)]


def _not_runc(spec: dict[str, Any], on: set[tuple[str, str]], handlers: dict[str, Any]) -> str:
    """Why an enforcing profile is not written for this workload's runtime, or "". No runtime class is the node's
    default, which the input cannot name: the header says the profile was derived for runc."""
    classes = {rc for _node, rc in on if rc}
    if isinstance(spec.get("runtimeClassName"), str) and spec["runtimeClassName"]:
        classes.add(spec["runtimeClassName"])
    for rc in sorted(classes):
        if handlers.get(rc) != "runc":
            return (
                f"its pods run under runtimeClassName {_safe(rc)}, "
                + (
                    f"whose handler is {_safe(str(handlers[rc]))}, not runc"
                    if rc in handlers
                    else "and the input holds no RuntimeClass that says its handler is runc"
                )
                + f": {RUNC_ONLY}"
            )
    return ""


def runc_floor(abi: str) -> list[str]:
    """The floor's calls this ABI has."""
    return sorted({name for name, _where in RUNC_FLOOR} & syscall_module.names(abi))


def _arches(data: list[dict[str, Any]]) -> dict[str, str]:
    from kube_noob.containment import assess

    return assess._arches(data)


def _merge(into: syscall_module.Seen, seen: syscall_module.Seen) -> None:
    for abi, ids in seen.ids.items():
        into.ids.setdefault(abi, set()).update(ids)
    into.events += seen.events
    into.no_id += seen.no_id
    into.untimed += seen.untimed
    if seen.first and (not into.first or syscall_module.earlier(seen.first, into.first)):
        into.first = seen.first
    if seen.last and (not into.last or syscall_module.earlier(into.last, seen.last)):
        into.last = seen.last
    into.nodes |= seen.nodes
    into.overflow = into.overflow or seen.overflow
    for p, n in seen.policies.items():
        into.policies[p] = into.policies.get(p, 0) + n


def _unwitnessed(
    ref: str, placed: canary_module.Placement, witnessed: set[tuple[str, str]], log: SensorLog, canary: str | None
) -> str:
    """Why this workload's window is not a witnessed one, or ""."""
    if ref in placed.idle:
        return "it runs no pod, so nothing was recorded for it"
    if ref in placed.unknown:
        return (
            "no pod of it in the input names a node, so no canary can be placed beside it: export its Pods with "
            "their status"
        )
    short = next(((wanted, have) for r, wanted, have in placed.short if r == ref), None)
    if short is not None:
        return (
            f"it runs more pods than the input exports ({short[1]} of "
            f"{short[0] if short[0] is not None else 'a number the input does not give'}): a pod nobody exported "
            "may be on a node no canary was fired on"
        )
    on = placed.keys.get(ref) or set()
    if canary is None:
        return "no canary was given, so its window is not witnessed"
    without = sorted(on - witnessed)
    if without or not on:
        return (
            f"the sensor showed no canary {canary} on "
            + (", ".join(_safe(canary_module.shown(k)) for k in without[:5]) or "any node it runs on")
            + ": the sensor is not shown to have been watching there"
        )
    lossy = sorted({k[0] for k in on} & log.lost_nodes)
    if lossy:
        return (
            f"the sensor dropped events on {', '.join(_safe(n) for n in lossy[:5])} in this file: what its "
            "containers did there is missing, not absent"
        )
    return ""


def _seccomp_for(
    cname: str,
    pods: list[tuple[str, str]],
    per_pod: dict[tuple[str, str], syscall_module.Seen],
    log: SensorLog,
    mode: str,
    policies: tuple[str, ...],
    unvouched: dict[str, int],
    *,
    since: datetime | None,
    canary_at: dict[tuple[str, str], list[str]],
    started: dict[str, list[str]],
    runtime_problem: str,
) -> tuple[str, tuple[dict[str, Any], str, dict[str, Any]] | None]:
    """("", (profile, abi, what it rests on)) or (why no profile is proposed for this container, None)."""
    falco: set[str] = set()
    for ns, pod in pods:
        falco |= log.syscalls.falco.get((ns, pod, cname), set())
    if not per_pod:
        why = "the evidence records no syscalls for this container"
        if not policies:
            why += ": no policy was named as the syscall recorder (--syscall-policy NAME)"
            if unvouched:
                why += (
                    f"; the file holds raw_syscalls events from {', '.join(_safe(p) for p in list(unvouched)[:3])}, "
                    "and kube-noob cannot tell a policy that records every call from one with a selector"
                )
        else:
            why += f": no raw_syscalls sys_enter event of {', '.join(_safe(p) for p in policies[:3])} names it"
        if falco:
            why += (
                f"; Falco's evt.type on its events ({len(falco)} kind(s)) names only the calls a rule matched, "
                "which is not a recording"
            )
        return why, None
    if not pods:
        return _NO_PODS, None  # no pod to hold the recording to: "every pod is covered" would be true of none
    missing = [f"{ns}/{pod}" for ns, pod in pods if (ns, pod) not in per_pod]
    if missing:
        return (
            f"no syscall was recorded for it in pod {_safe(missing[0])}"
            + (f" and {len(missing) - 1} more" if len(missing) > 1 else "")
            + ": the recording does not cover every pod of the workload"
        ), None
    # A Falco event that names the pod and no container: its call is some container's, and which is not known. It
    # is added to none, and no container of that pod gets a profile beside it (rt34 M1).
    loose = [f"{ns}/{pod}" for ns, pod in pods if log.syscalls.falco.get((ns, pod, ""))]
    if loose:
        return (
            f"a Falco event about pod {_safe(loose[0])} carries an evt.type and names no container: which container "
            "made that call cannot be told"
        ), None
    # ---- the recording is bound to the window, pod by pod (rt34 H2).
    spans: list[dict[str, Any]] = []
    for (ns, pod), seen in sorted(per_pod.items()):
        where = f"{ns}/{pod}"
        if (ns, pod) not in pods:
            return f"calls were recorded for it in pod {_safe(where)}, which the input does not place on a node", None
        if seen.untimed:
            return (
                f"{seen.untimed} recorded call(s) in pod {_safe(where)} carry no time: they cannot be placed in the "
                "window"
            ), None
        first, last = _when(seen.first), _when(seen.last)
        # The recording must overlap or follow the reviewed state: one that begins before the collection is kept
        # when it runs on past it (the pod is in the snapshot, and the canary rule below holds it to the window);
        # one that ended before the collection is about pods nobody reviewed.
        if since is None or last < since:
            return (
                f"the recording in pod {_safe(where)} ends at {seen.last}, before the collection"
                + (f" ({since.isoformat()})" if since is not None else "")
                + ": it neither overlaps nor follows what was reviewed, so it is not evidence about it"
            ), None
        inside = [t for t in canary_at.get((ns, pod), []) if first <= _when(t) <= last]
        if not inside:
            return (
                f"the recording in pod {_safe(where)} ({seen.first} to {seen.last}) does not hold the canary seen on "
                "its node: nothing shows the sensor was watching while it was made"
            ), None
        span = (last - first).total_seconds()
        if span < MIN_SPAN_SECONDS:
            return (
                f"the recording in pod {_safe(where)} spans {int(span)} second(s) over {seen.events} event(s), under "
                f"kube-noob's minimum of {MIN_SPAN_SECONDS}: that is not a recording of what the container does"
            ), None
        spans.append(
            {
                "pod": where,
                "events": seen.events,
                "first": seen.first,
                "last": seen.last,
                "spanSeconds": int(span),
                "beginsBeforeCollection": first < since,
                "canarySeenAt": inside[0],
                "distinctCalls": sum(len(ids) for ids in seen.ids.values()),
            }
        )
    total = syscall_module.Seen()
    for seen in per_pod.values():
        _merge(total, seen)
    if total.overflow:
        return f"more than {syscall_module.MAX_IDS} distinct syscall numbers were recorded: not a recording", None
    abis = sorted(total.ids)
    if not abis:
        return f"none of its {total.no_id} recorded call(s) names a syscall number and an ABI", None
    other = [a for a in abis if a not in syscall_module.ARCHITECTURES]
    if other:
        known = other[0] in syscall_module.OTHER_ABIS
        return (
            f"it made calls under the {_safe(other[0])} ABI, "
            + ("which no profile is written for" if known else "which is not an ABI Tetragon names")
        ), None
    if len(abis) != 1:
        return f"it was recorded under {' and '.join(abis)}: one profile cannot name the calls of both", None
    abi = abis[0]
    table = syscall_module.table()[abi]
    unknown = sorted(n for n in total.ids[abi] if n not in table)
    if unknown:
        return (
            f"syscall number {unknown[0]} ({abi}) is not in the table kube-noob holds: a profile that left it out "
            "would refuse a call the container makes"
        ), None
    names = {table[n] for n in total.ids[abi]}
    # ---- replicas that disagree: the one that lacks a call the other made did not record everything it does.
    diverge: list[dict[str, Any]] = []
    each = {f"{ns}/{pod}": {table[n] for n in seen.ids.get(abi, set())} for (ns, pod), seen in sorted(per_pod.items())}
    for where, held in each.items():
        lacking = sorted(names - held)
        if lacking:
            diverge.append({"pod": where, "lacks": lacking[:20], "lacksCount": len(lacking)})
    floor: list[str] = []
    if mode == "enforce":
        if diverge:
            return (
                f"its replicas were recorded making different calls: pod {_safe(diverge[0]['pod'])} lacks "
                f"{', '.join(diverge[0]['lacks'][:5])}"
                + (f" and {diverge[0]['lacksCount'] - 5} more" if diverge[0]["lacksCount"] > 5 else "")
                + f", which {', '.join(_safe(p) for p in each if p != diverge[0]['pod'])[:200]} made; a recording that "
                "lacks a call a replica makes is not complete, and an enforcing profile is not written from it"
            ), None
        if total.no_id:
            return (
                f"{total.no_id} recorded call(s) name no syscall (no ABI, or a number that is not one): a call the "
                "container made is not in the profile, and an enforcing profile is not written beside it"
            ), None
        if runtime_problem:
            return runtime_problem, None
        # The container's own start, inside the recording: without it the recording began after the entrypoint
        # ran, and what it called while starting is not in it (rt34 H1). Any execve will not do.
        for (ns, pod), seen in sorted(per_pod.items()):
            where = f"{ns}/{pod}"
            first, last = _when(seen.first), _when(seen.last)
            if not [t for t in started.get(where, []) if syscall_module.instant(t) and first <= _when(t) <= last]:
                return (
                    f"the container's own start is not inside the recording in pod {_safe(where)}: no process_exec "
                    "of its entrypoint (the manifest's command, or the image's ENTRYPOINT with --image-layout) falls "
                    "between its first and last recorded call, so what it calls while starting was not recorded"
                ), None
        floor = [n for n in runc_floor(abi) if n not in names]
    added = sorted(k for k in falco if k in syscall_module.names(abi) and k not in names)
    listed = names | set(added) | set(floor)
    info = {
        "syscalls": len(listed),
        "recorded": len(names),
        "falcoAdded": added,
        "falcoNotSyscalls": sorted(k for k in falco if k not in syscall_module.names(abi))[:50],
        "runcFloorAdded": floor,
        "recordsWithoutId": total.no_id,
        "replicasDiverge": diverge,
        "window": {"first": total.first, "last": total.last, "events": total.events},
        "pods": spans,
        "policies": dict(sorted(total.policies.items())),
    }
    return "", (seccomp_profile(listed, abi, mode), abi, info)


def _allowlist_for(
    ref: str,
    cname: str,
    pods: list[tuple[str, str]],
    resolved: dict[tuple[str, str, str, str], str],
    deciding: dict[str, list[str]],
    ran: dict[str, Any],
    with_images: bool,
) -> tuple[str, list[str], str]:
    """("", the paths, the window) or (why no allowlist is proposed for this container, [], "")."""
    if ran.get("dropped"):
        return f"{ran['dropped']} process event(s) past the caps were not kept: what ran is not all known", [], ""
    if deciding.get(ref):
        return (
            (
                f"what ran in it is held against it ({_safe(deciding[ref][0][:160])}): an allowlist learned from this "
                "window would allow it"
            ),
            [],
            "",
        )
    rows = {(pod, binary): real for (r, pod, c, binary), real in resolved.items() if r == ref and c == cname}
    if not rows:
        return "no process_exec event names this container: nothing shows what it runs", [], ""
    if not pods:
        return _NO_PODS, [], ""
    shown = {p for p, _ in rows}
    missing = [f"{ns}/{pod}" for ns, pod in pods if f"{ns}/{pod}" not in shown]
    if missing:
        return f"no process_exec event names it in pod {_safe(missing[0])}", [], ""
    unresolved = sorted(binary for (_pod, binary), real in rows.items() if not real)
    if unresolved:
        return (
            (
                f"{_safe(unresolved[0])} is not a file in an image kube-noob could read whole"
                + ("" if with_images else " (no --image-layout was given)")
                + ": Tetragon compares the file the kernel opened, after symbolic links, and only the image says which "
                "file that is"
            ),
            [],
            "",
        )
    paths = sorted({binary for _pod, binary in rows} | set(rows.values()))
    bad = [p for p in paths if not _PATH.match(p)]
    if bad:
        return (
            (f"{_safe(bad[0])} is not a plain path of at most {MAX_PATH_BYTES} bytes, so kube-noob will not write it"),
            [],
            "",
        )
    if len(paths) > MAX_PATHS:
        return f"it ran {len(paths)} distinct files, over kube-noob's limit of {MAX_PATHS} for one allowlist", [], ""
    return "", paths, f"process_exec events in {len({p for p, _ in rows})} pod(s) of this sensor file"


def seccomp_text(profile: dict[str, Any]) -> str:
    """The profile as the file's bytes: JSON and nothing else, which must read back as the profile."""
    text = json.dumps(profile, indent=2, ensure_ascii=True) + "\n"
    if sanitize.loads_bounded(text) != profile:
        raise KubeNoobError("a seccomp profile does not read back as generated, refused")
    return text


def header(plan: dict[str, Any]) -> list[str]:
    """What every file of this run is to be read with: nothing applied, the mode, the window, the evidence, what a
    node needs, and what the window cannot show."""
    from kube_noob import __version__

    win = plan["window"]
    mode = plan["mode"]
    lines = [
        "kube-noob runtime profile synthesis: seccomp profiles and executable allowlists, proposed from what a "
        "sensor recorded.",
        "NOTHING HERE HAS BEEN APPLIED. kube-noob never applies a profile or a policy and never contacts a cluster.",
        f"Mode: --profile-mode {mode}: defaultAction {plan['defaultAction']}"
        + (
            " (a call outside the list is logged and runs; nothing is refused)."
            if mode == "log"
            else " (a call outside the list FAILS with EPERM)."
        ),
        f"Window: canary {win['canary'] or '(none)'} seen after {win['collectedAt'] or '(no collection time)'} on "
        f"{len(win['nodesWitnessed'])} node(s)"
        + (f" ({', '.join(_safe(n) for n in win['nodesWitnessed'][:10])})" if win["nodesWitnessed"] else "")
        + f"; syscall events from {win['firstSyscallEvent'] or '(none)'} to {win['lastSyscallEvent'] or '(none)'}. "
        "'Not used' means not recorded in this window, and nothing more.",
        f"Evidence: manifests sha256:{plan['inputDigest']}; sensor events sha256:{plan['sensorEventsDigest']} "
        f"({win['sensorLines']} line(s))"
        + (f"; image layouts {', '.join(plan['imageLayouts'])}" if plan["imageLayouts"] else "; no image layout")
        + ".",
        f"A recording counts per pod only when it spans at least {MIN_SPAN_SECONDS // 60} minutes, overlaps or "
        "follows the collection, holds the canary seen on its node, and every event in it has a time.",
        (
            "Enforce: " + RUNC_ONLY + ". The calls runc's init makes after loading the filter are always allowed "
            "(read from its source, not traced)."
            if mode == "enforce"
            else "Log: a record that names no syscall is counted under recordsWithoutId, and replicas that differ "
            "are listed under replicasDiverge; neither is accepted under enforce."
        ),
        "Syscall recorder, as the operator named it (kube-noob cannot check that it has no selector): "
        + (", ".join(_safe(p) for p in plan["syscallPolicies"]) or "(none named)")
        + ".",
        f"Generated by kube-noob {__version__}.",
        "Prerequisites:",
        *(f"  - {p}" for p in plan["prerequisites"]),
        "What the window cannot show:",
        *(f"  - {p}" for p in plan["limits"]),
    ]
    done = plan["summary"]
    lines.append(
        f"{done['proposed']} file(s) proposed ({done['seccompProfiles']} seccomp, {done['execAllowlists']} "
        f"allowlist); {done['containersNotGenerated']} container(s) or workload(s) not generated."
    )
    lines += [f"Refused for every workload: {r}" for r in plan["refused"]]
    lines += [
        f"Not generated: {_safe(n['workload'])}"
        + (f" container {n['container']}" if n.get("container") else "")
        + f" ({n['profile']}): {n['reason']}"
        for n in plan["notGenerated"]
    ]
    return lines


def render_allowlists(plan: dict[str, Any]) -> str:
    """The executable allowlists as one YAML stream, the header first as comments. Refused (KubeNoobError) unless the
    stream parses back to exactly the generated policies, every string quoted (`tripwires._holds_only_the_policies`)."""
    out = [tripwires._comment("\n".join(plan["header"]))]
    for p in plan["execAllowlist"]:
        meta = p["policy"]["metadata"]
        notes = {k.removeprefix(tripwires.ANNOTATION): v for k, v in meta["annotations"].items()}
        out.append(
            "---\n"
            + tripwires._comment(
                f"Policy {meta['name']} in namespace {meta['namespace']}, for {p['workload']} container "
                f"{p['container']} (exec-allowlist).\n"
                f"mode: policy-mode {notes['mode']}\n"
                f"trigger: {notes['trigger']}\n"
                f"scope: {notes['scope']}\n"
                f"action: {notes['action']}\n"
                f"window: {notes['window']}\n"
                f"false-positive risks: {notes['false-positive-risks']}\n"
                f"rollback: {notes['rollback']}"
            )
            + yaml.dump(
                p["policy"], Dumper=tripwires._PolicyDumper, sort_keys=False, default_flow_style=False, width=4096
            )
        )
    text = "".join(out)
    tripwires._holds_only_the_policies(text, {"policies": plan["execAllowlist"]})
    return text


def files(plan: dict[str, Any]) -> dict[str, str]:
    """Every file of the run, by its path below the output directory: each seccomp profile (JSON, nothing else in
    it), the allowlists when there are any, and the plan with the header, which names every file's digest."""
    out: dict[str, str] = {}
    for s in plan["seccomp"]:
        if not re.fullmatch(r"seccomp/kube-noob(?:/[a-z0-9][-a-z0-9.]*){3}\.json", s["file"]) or s["file"] in out:
            raise KubeNoobError("a seccomp profile's path is not one kube-noob may write, refused")
        out[s["file"]] = seccomp_text(s["profile"])
    if plan["execAllowlist"]:
        out[EXEC_FILE] = render_allowlists(plan)
    out[PLAN_FILE] = json.dumps(plan, indent=2, ensure_ascii=True, default=str) + "\n"
    return out
