"""The containment verdict compiled to tripwires the operator's own sensor runs (G494).

A verdict that reads contained rests on assumptions the profile accepted. Some of them a syscall inside the pod can
refute: a connection to the cloud metadata endpoint means the CNI did not enforce the policy that should have stopped
it; a process running as UID 0 means admission did not set the restricted defaults; a read of the ServiceAccount token
in a pod whose spec turns the mount off means the pod holds a token the review said it did not. `posture tripwires`
writes one Falco rule per such assumption, per workload the verdict did not already find open, and names every other
accepted assumption with the reason it compiles to nothing.

The operator deploys the rules to their own Falco. When one fires, the alert -- a rule named `PREFIX` + guard +
workload, at priority Warning -- is read back by `posture contain --sensor-events` (G493) to the workload and the
assumption it refutes. kube-noob runs nothing: it writes text.

What holds it up:

- An unfired tripwire proves nothing, and the file says so in its first lines. Silence never enters a verdict.
- No rule blocks, kills or acts; every rule warns. Enforcement is a separate, opt-in output (`--enforce`, G525, at the
  end of this module) that writes Tetragon policies and never applies them.
- A name from the input is written into a condition only when it is a plain Kubernetes name; anything else is named
  as not compiled, so no input can change what a rule matches.
- The same input gives the same bytes.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

import yaml

from kube_noob import attack_paths as ap
from kube_noob import sanitize
from kube_noob.containment import assess, network, profile
from kube_noob.containment.identity import TOKEN_DIRS as TOKEN_MOUNTS
from kube_noob.containment.sensors import ESCAPE_FILES
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.yamlio import TerminalSafeDumper

SCHEMA = "kube-noob/tripwires v1"
PREFIX = "kube-noob tripwire: "
CNI = "cni-enforces-networkpolicy"
ADMISSION = "admission-sets-restricted-defaults"
TOKENLESS = "no-token"  # the name of a guard: a pod spec that mounts no token
#: Guards on the verdict's own claim that nothing in the pod reaches its node (RC-1), compiled for every workload the
#: verdict did not find open whatever the profile accepts (G497). NODE fires only on a kernel module that the kernel
#: LOADED: it checks CAP_SYS_MODULE against the node's own user namespace, so nothing a contained pod can arrange makes
#: it succeed, and its alert is a path out that was used. KERNEL fires on what a contained pod should not manage either
#: but that a legitimate one sometimes can, or that only looks like it from a path: a mount or setns inside its own
#: user namespace, an unprivileged BPF program, a write to a file whose name is an escape hatch's (`fd.name` ignores a
#: chroot, and any file may be called `release_agent`), a host credential file an image happens to ship. Its alert
#: leaves the verdict undetermined (rt11 F2).
NODE = "no-way-to-the-node"
KERNEL = "no-namespace-mount-or-bpf"
#: Node persistence (G540): a write from inside the pod to where the node runs code at boot or on a schedule. Like
#: KERNEL it is judged from a path, which may be the container's own file (an image that ships /etc/cron.d), so its
#: alert is RC-7 undetermined unless the reader shows the write reached the node through a hostPath.
PERSIST = "no-node-persistence"
#: Guards that are facts of the spec or claims of the verdict, not assumptions a profile accepts.
SPEC_GUARDS = frozenset({TOKENLESS, NODE, KERNEL, PERSIST})
#: Where a write makes the node run something later (G540): static pod manifests the kubelet starts, systemd units,
#: cron, the dynamic loader's preload list, the container runtimes' and the CNI's configuration (a CNI plugin runs as
#: root on the node for every pod), and the kubelet's own configuration and flags. A directory ends with "/";
#: "/etc/cron" is a prefix on purpose (crontab, cron.d, cron.daily and the rest).
PERSISTENCE_PATHS = (
    "/etc/kubernetes/manifests/",
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/run/systemd/system/",
    "/lib/systemd/system/",
    "/usr/lib/systemd/system/",
    "/etc/cron",
    "/var/spool/cron/",
    "/etc/ld.so.preload",
    "/etc/containerd/",
    "/etc/crio/",
    "/etc/cni/net.d/",
    "/var/lib/kubelet/config.yaml",
    "/var/lib/kubelet/kubeadm-flags.env",
    "/etc/kubernetes/kubelet.conf",
    "/etc/kubernetes/kubelet/",
    "/etc/default/kubelet",
    "/etc/sysconfig/kubelet",
)
#: Wherever a home directory is: an SSH key added for any user.
PERSISTENCE_SUFFIXES = ("/.ssh/authorized_keys", "/.ssh/authorized_keys2")
#: Files a write to which runs code on the node: the cgroup v1 release agent, the core dump pipe, the module loader,
#: hotplug and poweroff helper paths, a binfmt_misc handler, and the SysRq trigger.
ESCAPE_WRITES = ESCAPE_FILES  # the sensor reader's list, one list for both (G538)
#: The node's own credentials: the kubelet's client certificate and kubeconfig, and a control-plane node's.
HOST_CREDENTIAL_DIRS = ("/var/lib/kubelet/pki/", "/etc/kubernetes/pki/")
HOST_CREDENTIAL_FILES = (
    "/var/lib/kubelet/kubeconfig",
    "/etc/kubernetes/kubelet.conf",
    "/etc/kubernetes/admin.conf",
    "/etc/kubernetes/super-admin.conf",
)
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?\Z")
METADATA = ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")
#: The identity reader's two spellings of the ServiceAccount token directory, as a prefix (G538: one list).
TOKEN_DIRS = tuple(f"{d}/" for d in TOKEN_MOUNTS)
HEADER = (
    "# kube-noob tripwires: Falco rules compiled from a containment verdict.\n"
    "# An unfired tripwire proves nothing: it is one more place an assumption could fail and be seen.\n"
    "# Each rule warns and never blocks. When one fires, give Falco's JSON output to\n"
    "# `kube-noob posture contain --sensor-events FILE` to read it back to the workload and the assumption.\n"
    "# Validate with `falco --validate FILE` before deploying. Load this file before falco_rules.yaml, or set\n"
    "# `rule_matching: all`: with Falco's default `first`, one of its own rules that matches the same event fires\n"
    "# instead and the alert is not read back as this tripwire.\n"
)

#: The accepted assumptions no syscall rule can refute, and why: each is read somewhere else.
NOT_COMPILED: dict[str, str] = {
    "rbac-input-complete": "a right the input does not hold is used through the API server: --audit-log reads it",
    "mounted-secrets-hold-no-api-credentials": "what a Secret holds is not visible to a rule on the pod's syscalls",
    "admission-mutation-preserves-containment": "admission acts in the API server: --audit-log reads it",
    "workload-input-complete": "a workload the input lacks shows in the audit log or a cluster export, not in a pod",
    "cluster-dns-is-not-a-relay": "what the resolver forwards happens on the resolver, not in the pod",
    "websocket-upgrade-needs-create": "the API server's version and feature gate show in its audit log, not in a pod",
    "devices-do-not-reach-the-node": "a device's path differs by vendor; no rule can be specific enough",
}


def _quote(text: str) -> str:
    return json.dumps(text)


def _pod_match(kind: str, ns: str, name: str, longer: tuple[tuple[str, str], ...] = ()) -> str:
    """The pods of one workload: a controller's pods share its name and a dash, and so do those of any workload whose
    name begins with it and a dash (`web` and `web-node`), which are excluded by name (rt11 F1)."""
    pod = f"k8s.pod.name = {_quote(name)}" if kind == "Pod" else f"k8s.pod.name startswith {_quote(name + '-')}"
    others = "".join(
        f" and not k8s.pod.name = {_quote(o)}" if k == "Pod" else f" and not k8s.pod.name startswith {_quote(o + '-')}"
        for k, o in longer
    )
    return f"k8s.ns.name = {_quote(ns)} and {pod}{others}"


#: The container runtime's own processes join a container's namespaces for every exec and exec probe (runc 1.4 does
#: so from inside the container's cgroup): a setns by one of them is not the pod's (rt11 F3).
RUNTIME = 'not (proc.name startswith "runc" or proc.name = "crun")'


def _persist_condition(where: str) -> str:
    starts = " or ".join(f"fd.name startswith {_quote(p)}" for p in PERSISTENCE_PATHS)
    ends = " or ".join(f"fd.name endswith {_quote(s)}" for s in PERSISTENCE_SUFFIXES)
    return (
        "evt.type in (open, openat, openat2, creat, open_by_handle_at) and fd.num >= 0 and "
        f"(evt.type = creat or evt.is_open_write = true) and ({starts} or {ends}) and container.id != host and {where}"
    )


PERSIST_SEES = (
    "a file opened for writing where the node runs code at boot or on a schedule (static pods, systemd, cron, an SSH "
    "authorized_keys, /etc/ld.so.preload, the runtime's or the CNI's configuration, the kubelet's), from inside the pod"
)
#: Output fields the reader judges a persistence alert by (sensors._falco_access): what was opened, how, by what.
PERSIST_OUTPUT = (
    "evt.type=%evt.type fd.name=%fd.name evt.is_open_write=%evt.is_open_write evt.rawres=%evt.rawres "
    "fd.num=%fd.num proc.exepath=%proc.exepath proc.pname=%proc.pname container.name=%container.name"
)


def _rules_for(kind: str, ns: str, name: str, longer: tuple[tuple[str, str], ...] = ()) -> dict[str, tuple[str, str]]:
    """guard -> (condition, what it sees)."""
    where = _pod_match(kind, ns, name, longer)
    metadata = ", ".join(_quote(ip) for ip in METADATA)
    token = " or ".join(f"fd.name startswith {_quote(d)}" for d in TOKEN_DIRS)
    hatches = ", ".join(_quote(f) for f in ESCAPE_WRITES)
    creds = " or ".join(
        [f"fd.name startswith {_quote(d)}" for d in HOST_CREDENTIAL_DIRS]
        + [f"fd.name in ({', '.join(_quote(f) for f in HOST_CREDENTIAL_FILES)})"]
    )
    return {
        # Data returned from the endpoint, not a connect: a non-blocking connect returns EINPROGRESS before a policy
        # that works drops the packet, so a connect event cannot tell an attempt from a connection (rt9 F1).
        CNI: (
            f"evt.type in (read, recvfrom, recvmsg) and evt.dir = < and evt.rawres > 0 and fd.sip in ({metadata}) "
            f"and {where}",
            "data returned from the cloud metadata endpoint, which NetworkPolicy should have stopped",
        ),
        ADMISSION: (
            f"evt.type in (execve, execveat) and evt.dir = < and user.uid = 0 and container.id != host and {where}",
            "a process running as UID 0, which restricted defaults would have refused",
        ),
        # fd.num >= 0: fd.name is filled from the event even when the open failed, as for a probe that finds no
        # token (rt9 F2; Falco's own open_read macro checks the same).
        TOKENLESS: (
            f"evt.type in (open, openat, openat2) and evt.is_open_read = true and fd.num >= 0 and ({token}) "
            f"and {where}",
            "a read of a ServiceAccount token in a pod whose spec turns the token mount off",
        ),
        # Success only (evt.rawres, fd.num): a refused attempt is what the containment is for, not its failure.
        NODE: (
            f"evt.type in (init_module, finit_module) and evt.dir = < and evt.rawres = 0 and container.id != host "
            f"and {where}",
            "a kernel module the kernel loaded from inside the pod",
        ),
        KERNEL: (
            "((evt.type in (setns, mount, bpf) and evt.dir = < and evt.rawres >= 0 and "
            f"{RUNTIME}) or "
            "(evt.type in (open, openat, openat2, creat, open_by_handle_at) and fd.num >= 0 and "
            "(evt.type = creat or evt.is_open_write = true) and "
            f'(fd.name endswith "/release_agent" or fd.name in ({hatches}))) or '
            f"(evt.type in (open, openat, openat2) and evt.is_open_read = true and fd.num >= 0 and ({creds}))) "
            f"and container.id != host and {where}",
            "a namespace joined, a filesystem mounted or a BPF call that succeeded, a write opened on a file named "
            "like one that runs code on the node, or the node's own credentials read, from inside the pod",
        ),
    }


def compile_documents(docs: list[Any], prof: profile.Profile, *, canary: str | None = None) -> dict[str, Any]:
    """Tripwires for every workload the verdict did not find open, and every accepted assumption accounted for.
    ``canary``: a nonce, or "auto" for one made from the input's digest; the plan then carries the canary rule and the
    command that fires it on each node a reviewed pod runs on (G513)."""
    digest = hashlib.sha256(json.dumps(docs, sort_keys=True, default=str).encode()).hexdigest()
    report = assess.assess_documents(docs, prof, input_digest=digest)
    verdicts = {w["workload"]: w["verdict"] for w in report["workloads"]}
    data = [d for d in docs if isinstance(d, dict)]
    # Only workloads no other workload in the input owns: an owned ReplicaSet or Pod would compile a second rule for
    # the same pod, and Falco's default `rule_matching: first` fires only one of them (rt9 F3).
    sites = ap._sites(ap.Inventory.from_documents(data), owned=False)
    compiled: list[dict[str, str]] = []
    not_compiled: list[dict[str, str]] = [
        {"assumption": a, "workload": "", "reason": NOT_COMPILED[a]} for a in sorted(prof.accepted) if a in NOT_COMPILED
    ]
    named = sorted(zip(network._refs(sites), sites, strict=True), key=lambda rs: (-len(ap._name(rs[1].obj)), rs[0]))
    for ref, site in named:
        kind, ns, name = str(site.obj.get("kind")), ap._ns(site.obj), ap._name(site.obj)
        guards = [a for a in sorted(prof.accepted) if a in (CNI, ADMISSION)]
        if site.spec.get("automountServiceAccountToken") is False and not _mounts_a_token(site.spec):
            guards.append(TOKENLESS)
        guards += [NODE, KERNEL, PERSIST]

        def skip(reason: str, guards: list[str] = guards, ref: str = ref) -> None:
            for g in guards:
                not_compiled.append(
                    {"assumption": "" if g in SPEC_GUARDS else g, "guard": g, "workload": ref, "reason": reason}
                )

        if verdicts.get(ref) == "not-contained":
            skip("already not contained: the ledger's cuts are the work, not a tripwire")
            continue
        if kind != "Pod" and len(name) > MAX_NAME:
            skip("its name is long enough that its pods' generated names are cut, so no rule could match them")
            continue
        if not (_NAME.match(ns) and _NAME.match(name)) or "[" in ref:
            for g in guards:
                not_compiled.append(
                    {
                        "assumption": "" if g in SPEC_GUARDS else g,
                        "guard": g,
                        "workload": ref,
                        "reason": "its namespace or name is not a plain Kubernetes name, so kube-noob will not "
                        "write it into a rule",
                    }
                )
            continue
        # Every workload in the input (compiled or not) whose pods this rule's pod match would also take in.
        longer = tuple(
            sorted(
                {
                    (str(o.obj.get("kind")), ap._name(o.obj))
                    for o in sites
                    if ap._ns(o.obj) == ns and ap._name(o.obj).startswith(f"{name}-") and _NAME.match(ap._name(o.obj))
                }
            )
        )
        rules = _rules_for(kind, ns, name, longer)
        rules[PERSIST] = (_persist_condition(_pod_match(kind, ns, name, longer)), PERSIST_SEES)
        for g in guards:
            condition, sees = rules[g]
            compiled.append(
                {
                    "workload": ref,
                    "assumption": "" if g in SPEC_GUARDS else g,
                    "guards": g,
                    "rule": f"{PREFIX}{g}: {ref}",
                    "sees": sees,
                    "condition": condition,
                }
            )
    return {
        "schema": SCHEMA,
        "engine": "falco",
        "inputDigest": report["inputDigest"],
        "verdict": report["verdict"],
        "compiled": compiled,
        "notCompiled": not_compiled,
        "note": "an unfired tripwire proves nothing",
        **({"canary": _canary(data, canary, report["inputDigest"])} if canary is not None else {}),
    }


def _canary(data: list[dict[str, Any]], nonce: str, digest: str) -> dict[str, Any]:
    from kube_noob.containment import canary

    every = ap._sites(ap.Inventory.from_documents(data), owned=True)
    chosen = canary.auto(digest) if nonce == "auto" else canary.check(nonce)
    return canary.plan(list(zip(network._refs(every), every, strict=True)), chosen)


#: A workload name past this length has its pods' generated names cut before their suffix (they are cut to 58).
MAX_NAME = 40
#: The pod names each kind's controller generates: a rule's alert refutes its workload only for such a pod (rt9 F4).
_SHAPES = {
    "Deployment": r"-[a-z0-9]{1,10}-[a-z0-9]{5}",
    "ReplicaSet": r"-[a-z0-9]{5}",
    "ReplicationController": r"-[a-z0-9]{5}",
    "DaemonSet": r"-[a-z0-9]{5}",
    "Job": r"-[a-z0-9]{5}",
    "StatefulSet": r"-[0-9]+",
    "CronJob": r"-[0-9]+-[a-z0-9]{5}",
    "DeploymentConfig": r"-[0-9]+-[a-z0-9]{5}",
}


def _mounts_a_token(spec: dict[str, Any]) -> bool:
    """A pod that mounts a token at the standard path itself: a read there is not a token it should not hold (F6)."""
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for c in spec.get(key) or []:
            for m in (c.get("volumeMounts") or []) if isinstance(c, dict) else []:
                path = str(m.get("mountPath", "")).rstrip("/") + "/" if isinstance(m, dict) else ""
                if any(d.startswith(path) or path.startswith(d) for d in TOKEN_DIRS):
                    return True
    return False


def names_pod(workload: str, ns: str, pod: str) -> bool:
    """Whether a pod of this name, in this namespace, is one the workload's controller would have created."""
    kind, _, rest = workload.partition("/")
    wns, _, name = rest.partition("/")
    if wns != ns or not name:
        return False
    if kind == "Pod":
        return pod == name
    shape = _SHAPES.get(kind)
    return bool(shape and re.fullmatch(re.escape(name) + shape, pod))


GUARDS = frozenset({CNI, ADMISSION, TOKENLESS, NODE, KERNEL, PERSIST})


def render(doc: dict[str, Any]) -> str:
    """The Falco rules file, deterministic, header first."""
    out = [HEADER]
    witness = doc.get("canary")
    if witness:
        from kube_noob.containment import canary as canary_module

        # First in the file, and the file before falco_rules.yaml: with `rule_matching: first` a rule above it that
        # matches the same exec (a stock shell rule, the UID 0 tripwire) would fire instead and the canary would
        # never be seen. Its condition is the no-op exactly (canary.condition), so no other exec stops at it.
        out.append(
            f"# Canary {witness['nonce']}: a positive control through this same pipeline. Fire it once on each node,\n"
            "# then give Falco's output to `kube-noob posture contain --sensor-events FILE --canary "
            f"{witness['nonce']}`.\n"
            "# The command is a shell no-op; it changes nothing in the pod. A canary shows the sensor saw one process\n"
            "# on that node at that time, and nothing more.\n"
            + "".join(
                f"#   node {canary_module.shown((f['node'], f['runtimeClassName']))}: {f['command']}\n"
                + "".join(f"#     or: {other}\n" for other in f["alternatives"])
                for f in witness["fire"]
            )
            + "# Each command needs the `create` verb on `pods/exec` in that namespace, and a shell at /bin/sh in the\n"
            "# container: where the first pod has none, use one of the others listed for the node.\n"
            + (
                ""
                if witness["fire"]
                else "#   (the input names no node for any pod: export the Pods with their status)\n"
            )
            + (
                f"# {len(witness['nodeUnknown']) + witness['nodeUnknownWithheld']} workload(s) have no exported "
                "Pod that names a node, or fewer exported Pods than they run; `--format json` lists them.\n"
                if witness["nodeUnknown"]
                else ""
            )
            + "# Tetragon needs no rule here: it exports every exec, and the canary is read from that event.\n"
            "- rule: " + _quote(witness["rule"]) + "\n"
            "  desc: " + _quote("kube-noob canary: the no-op an operator runs to show this sensor sees the node") + "\n"
            "  condition: " + _quote(witness["condition"]) + "\n"
            "  output: "
            + _quote(
                f"{witness['rule']} (k8s.ns.name=%k8s.ns.name k8s.pod.name=%k8s.pod.name proc.cmdline=%proc.cmdline)"
            )
            + "\n"
            "  priority: WARNING\n"
            "  tags: [kube-noob, canary]\n"
        )
    for c in doc["compiled"]:
        out.append(
            "- rule: " + _quote(c["rule"]) + "\n"
            "  desc: " + _quote(f"kube-noob containment tripwire for {c['workload']}: {c['sees']}") + "\n"
            "  condition: " + _quote(c["condition"]) + "\n"
            "  output: "
            + _quote(
                f"{PREFIX}{c['guards']}: {c['workload']} "
                "(k8s.ns.name=%k8s.ns.name k8s.pod.name=%k8s.pod.name proc.cmdline=%proc.cmdline"
                + (f" {PERSIST_OUTPUT}" if c["guards"] == PERSIST else "")
                + ")"
            )
            + "\n"
            "  priority: WARNING\n"
            "  tags: [kube-noob, tripwire]\n"
        )
    if not doc["compiled"] and not witness:
        out.append("[]\n")
    return "".join(out)


def parse_rule(rule: str) -> tuple[str, str] | None:
    """(guard, workload) of a rule this module wrote; None for any other rule."""
    if not rule.startswith(PREFIX):
        return None
    guard, sep, workload = rule[len(PREFIX) :].partition(": ")
    return (guard, workload) if sep and guard in GUARDS and workload else None


# ------------------------------------------------------------------------- runtime enforcement policy generation (G525)
#
# `posture tripwires --enforce` writes Tetragon TracingPolicyNamespaced files for a small reviewed set of templates, for
# the reviewed workloads whose verdict is contained. It writes text: nothing here applies a policy or reads a cluster,
# and without `--enforce` nothing above changes by a byte. Every Tetragon fact below was read from cilium/tetragon at
# 7b8d2bd81c00a3dcdfb2a887569d60a3df06864e (2026-12-11), and every kernel fact from torvalds/linux at the tag named;
# the path is cited where it is used.

ENFORCE_SCHEMA = "kube-noob/enforcement-policies v1"
TP_API_VERSION = "cilium.io/v1alpha1"
TP_KIND = "TracingPolicyNamespaced"
#: The annotation prefix every generated policy carries its provenance and semantics under.
ANNOTATION = "kube-noob.io/"
#: Tetragon's two policy modes, as the `policy-mode` option spells them (pkg/tracingpolicy/mode.go). In `monitor` the
#: BPF program skips the enforcement actions and still posts the event (bpf/process/generic_calls.h do_actions:
#: "if it is, skip enforcement actions"; `post` stays true), so a monitor-mode policy shows what it would have acted on.
MODES = ("monitor", "enforce")
#: Monitor first: `enforce` is written only when it is asked for by name (rt31 M4). A monitor file carries no
#: enforcement action at all, so it cannot act on any Tetragon version: one that does not know `policy-mode` ignores
#: the option without a word (pkg/sensors/tracing/options.go getSpecOptions skips a name it does not know) and would
#: otherwise run the actions (rt33 M1). A selector with no matchActions posts its event (do_actions: `post` starts
#: true); the BPF side also falls back to enforce when it cannot read the policy's mode (do_actions: `enforce_mode`
#: stays true when the policy_conf lookup fails), which a file with no actions does not care about either.
DEFAULT_MODE = "monitor"
_ENFORCING_ACTIONS = frozenset({"Sigkill", "Override", "Signal", "NotifyEnforcer"})
_CONFIRM_MODE = (
    "after applying, run `tetra tracingpolicy list` and confirm that this policy's MODE column reads as written; "
    "`tetra tracingpolicy add --mode` and `tetra tp set-mode` override the policy's own policy-mode "
    "(docs/concepts/tracing-policy/mode.md)"
)
_SCOPE_CHECKED = (
    "checked against the objects given only: a DaemonSet, StatefulSet or Pod with the same labels in this namespace "
    "that was not given is selected too; run the validate-scope command before applying"
)
#: kernel_read_file_id READING_MODULE and kernel_load_data_id LOADING_MODULE are 2 from Linux 5.10
#: (include/linux/kernel_read_file.h at v5.10: UNKNOWN, FIRMWARE, MODULE; Tetragon's examples/tracingpolicy/
#: modules-nohost.yaml matches "2"). Before 5.10 they were not: include/linux/fs.h at v5.4 has FIRMWARE_PREALLOC_BUFFER
#: at 2 and MODULE at 3, and at v5.9 FIRMWARE_EFI_EMBEDDED moved MODULE to 4 (rt31 M1). So the module template states
#: Linux 5.10 or later, and claims nothing on an older kernel.
_MODULE_ID = "2"
#: MAY_WRITE in security_file_permission's mask (examples/tracingpolicy/filename_monitoring.yaml: "0x02 is MAY_WRITE").
#: Matched with `Mask` (docs/concepts/tracing-policy/selectors.md: "arg & value"), so a write with MAY_APPEND is one.
_MAY_WRITE_MASK = "2"
#: -EPERM: the value the call returns instead of running. Non-zero, as Tetragon requires on a security_ hook
#: (pkg/sensors/tracing/generickprobe.go validateOverride: "fmod_ret treats a 0 return value as 'call the function'").
_EPERM = -1
#: The escape hatches of ESCAPE_WRITES by what their path ends with below the mount point (/proc or /sys), so a procfs
#: or sysfs mounted elsewhere in the pod is still named; and the cgroup v1 release agent, which any cgroup may carry.
ESCAPE_SUFFIXES = (
    *(p.removeprefix("/proc") if p.startswith("/proc/") else p.removeprefix("/sys") for p in ESCAPE_WRITES),
    "/release_agent",
)
#: A kube-noob limit, not Tetragon's: at most this many generated policies on one kernel function per file. Each
#: policy's Override on a security_ hook is its own fmod_ret program on that function's BPF trampoline, and a
#: trampoline holds at most BPF_MAX_TRAMP_LINKS programs of every kind together: 38, or 27 on s390x
#: (include/linux/bpf.h at v6.12). 32 leaves room for the node's other programs; every one also runs on the hook's
#: hot path, security_file_permission's on every read and write (rt31 L3).
MAX_PER_HOOK = 32
#: The option a generated policy always carries. Tetragon refuses an Override on a security_ hook while kprobe_multi
#: is in use ("can't override ... with kprobe_multi, use --disable-kprobe-multi option": generickprobe.go
#: validateOverride, and useMulti is on wherever the kernel has kprobe_multi), so the policy turns it off for itself
#: (docs/concepts/tracing-policy/options.md). `policy-mode` is always stated as well (mode.md), never left to a default.
_MULTI_OFF = {"name": "disable-kprobe-multi", "value": "1"}
_PREREQUISITES = (
    "Tetragon's TracingPolicyNamespaced CRD with its OCI runtime hooks installed; without them Tetragon applies a "
    "namespaced policy best-effort from the API server, and a container's first processes can run before it applies "
    "(docs/concepts/tracing-policy/k8s-filtering.md)",
    "Override on a security_ hook: a kernel of 5.7 or later with BTF and BPF modify-return (fmod_ret); on arm64 the "
    "BPF trampoline fmod_ret needs arrived in Linux 6.0 (arch/arm64/net/bpf_jit_comp.c); Tetragon refuses the policy "
    "where fmod_ret is not available (selectors.md, Override action; generickprobe.go validateOverride)",
    "kprobe_multi off for this policy: the disable-kprobe-multi option is set",
    "Sigkill: large BPF programs, normally Linux 5.3 or later (selectors.md, Sigkill action)",
)
_MODULE_KERNEL = (
    "Linux 5.10 or later on every node it is applied to: before 5.10 the kernel numbered READING_MODULE and "
    "LOADING_MODULE 3 or 4, and the id this policy matches (2) was FIRMWARE_PREALLOC_BUFFER, so on an older kernel it "
    "acts on a firmware load and never on a module load. A RHEL 8 kernel (4.18; the OpenShift releases whose nodes run "
    "it) is not supported by this template"
)
#: Service meshes that inject containers into a pod at admission (an init container that runs iptables with NET_ADMIN,
#: a proxy): the label or annotation each documents for turning injection on, on the pod or its Namespace, and the
#: names of the containers they add. A reviewed pod that gets containers nobody reviewed gets no policy (rt31 M2).
_MESH_KEYS = (
    "istio-injection",
    "istio.io/rev",
    "sidecar.istio.io/inject",
    "linkerd.io/inject",
    "kuma.io/sidecar-injection",
    "consul.hashicorp.com/connect-inject",
    "openservicemesh.io/sidecar-injection",
)
_MESH_OFF = frozenset({"false", "disabled"})
_MESH_CONTAINERS = frozenset(
    {"istio-init", "istio-proxy", "istio-validation", "linkerd-init", "linkerd-proxy", "kuma-init", "kuma-sidecar"}
)


@dataclass(frozen=True)
class Template:
    """One reviewed enforcement template. ``refusal`` set: it is never generated with --enforce, for that reason.
    ``default``: generated when --enforce-template is not given; one that is not is generated only when named."""

    name: str
    trigger: str
    action: str
    kills: str
    prevents: str
    false_positives: tuple[str, ...]
    source: str
    probes: tuple[dict[str, Any], ...] = ()
    refusal: str = ""
    default: bool = True
    prerequisites: tuple[str, ...] = ()
    #: What the policy costs every process on the node, not only the pods it selects.
    node_cost: str = ""


def _override_kill() -> list[dict[str, Any]]:
    """Override with the Sigkill beside it, as Tetragon's enforcement concept says to pair them: "sending a SIGKILL
    signal does not always stop the operation ... To ensure the operation is not completed, though, the Signal action
    should be combined with the Override action" (docs/concepts/enforcement/_index.md)."""
    return [{"action": "Override", "argError": _EPERM}, {"action": "Sigkill"}]


def _module_probe(call: str, args: list[dict[str, Any]], selector: dict[str, Any]) -> dict[str, Any]:
    """A hook of examples/tracingpolicy/modules-nohost.yaml, minus its host-PID-namespace filter: the scope here is the
    pods a podSelector selects, and that filter would exempt a pod run with hostPID. `syscall: false` is written out:
    the CRD defaults it to true, which would hook the wrong symbol."""
    return {
        "call": call,
        "syscall": False,
        "return": True,
        "args": args,
        "returnArg": {"index": 0, "type": "int"},
        "selectors": [selector],
    }


def _module_probes() -> tuple[dict[str, Any], ...]:
    return (
        _module_probe(
            "security_kernel_read_file",
            [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
            {
                "matchArgs": [{"index": 1, "operator": "Equal", "values": [_MODULE_ID]}],
                "matchActions": _override_kill(),
            },
        ),
        _module_probe(
            "security_kernel_load_data",
            [{"index": 0, "type": "int"}],
            {
                "matchArgs": [{"index": 0, "operator": "Equal", "values": [_MODULE_ID]}],
                "matchActions": _override_kill(),
            },
        ),
    )


def _autoload_probes() -> tuple[dict[str, Any], ...]:
    """The kernel asking for a module on the process's behalf: the call that needed it fails, the process lives."""
    return (
        _module_probe(
            "security_kernel_module_request",
            [{"index": 0, "type": "string"}],
            {"matchActions": [{"action": "Override", "argError": _EPERM}]},
        ),
    )


def _escape_probes() -> tuple[dict[str, Any], ...]:
    """security_file_permission, the hook Tetragon's file policies use for writes (examples/quickstart/
    file_monitoring_enforce.yaml, examples/tracingpolicy/filename_monitoring.yaml; docs/content/en/docs/use-cases/
    filename-access.md: "a common execution point" for write, writev, copy_file_range, sendfile, aio and io_uring)."""
    return (
        {
            "call": "security_file_permission",
            "syscall": False,
            "return": True,
            "args": [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
            "returnArg": {"index": 0, "type": "int"},
            "selectors": [
                {
                    "matchArgs": [
                        {"index": 0, "operator": "Postfix", "values": list(ESCAPE_SUFFIXES)},
                        {"index": 1, "operator": "Mask", "values": [_MAY_WRITE_MASK]},
                    ],
                    "matchActions": _override_kill(),
                }
            ],
        },
    )


def _persistence_probes() -> tuple[dict[str, Any], ...]:
    """security_file_permission with MAY_WRITE, as escape-writes hooks it, on the node-persistence paths (G540): one
    selector for the prefixes, one for the authorized_keys suffixes, each with its Override and Sigkill."""
    return (
        {
            "call": "security_file_permission",
            "syscall": False,
            "return": True,
            "args": [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
            "returnArg": {"index": 0, "type": "int"},
            "selectors": [
                {
                    "matchArgs": [
                        {"index": 0, "operator": operator, "values": list(values)},
                        {"index": 1, "operator": "Mask", "values": [_MAY_WRITE_MASK]},
                    ],
                    "matchActions": _override_kill(),
                }
                for operator, values in (("Prefix", PERSISTENCE_PATHS), ("Postfix", PERSISTENCE_SUFFIXES))
            ],
        },
    )


TEMPLATES: dict[str, Template] = {
    "module-load": Template(
        "module-load",
        trigger="a process in a selected pod loads a kernel module: finit_module (security_kernel_read_file, id "
        "READING_MODULE) or init_module (security_kernel_load_data, id LOADING_MODULE)",
        action="Override argError -1 and Sigkill",
        kills="the process that calls init_module or finit_module is killed (Sigkill)",
        prevents="Override makes the security hook return -EPERM, so the kernel does not load the module; on Linux "
        "5.10 or later only",
        false_positives=(
            "a pod that loads a module on purpose (a CNI, CSI, VPN or GPU driver agent); such a pod is normally "
            "privileged, found not contained, and given no policy",
        ),
        source="cilium/tetragon examples/tracingpolicy/modules-nohost.yaml, "
        "examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml",
        probes=_module_probes(),
        prerequisites=(_MODULE_KERNEL,),
    ),
    "module-autoload": Template(
        "module-autoload",
        trigger="a call in a selected pod makes the kernel request a module it has not loaded "
        "(security_kernel_module_request)",
        action="Override argError -1",
        kills="no: the process lives, and the call that needed the module fails",
        prevents="Override makes the request fail, so the kernel does not load the module",
        false_positives=(
            "LOUD: ordinary software needs modules the kernel loads on request: iptables or nftables run by an init "
            "container with NET_ADMIN (a service mesh's), an SCTP, kTLS or AF_ALG socket, a filesystem type mounted in "
            "the pod's own user namespace. Each of those calls fails where the kernel would have loaded the module, "
            "and the caller reports it as its own error (EAFNOSUPPORT, EPROTONOSUPPORT or ENOENT), not as EPERM. "
            "Not generated unless named",
        ),
        source="cilium/tetragon examples/tracingpolicy/modules-nohost.yaml, "
        "examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml",
        probes=_autoload_probes(),
        default=False,
    ),
    "escape-writes": Template(
        "escape-writes",
        trigger="a write the kernel is about to let through (security_file_permission, MAY_WRITE in its mask) to a "
        "file whose path ends like a node escape hatch: " + ", ".join(ESCAPE_SUFFIXES),
        action="Override argError -1 and Sigkill",
        kills="the writing process is killed (Sigkill)",
        prevents="Override makes security_file_permission return -EPERM, so the write does not happen",
        false_positives=(
            "a pod that tunes its node on purpose (a sysctl or core dump handler agent); such a pod is normally "
            "privileged, found not contained, and given no policy",
            "a file in the pod's own volumes whose path ends like one of these (any cgroup may hold a release_agent)",
            "not seen: a write through a procfs or sysfs mounted where the path does not end like these; mounting one "
            "needs CAP_SYS_ADMIN, which the KERNEL tripwire watches",
        ),
        source="cilium/tetragon examples/quickstart/file_monitoring_enforce.yaml, "
        "examples/tracingpolicy/filename_monitoring.yaml, docs/content/en/docs/use-cases/filename-access.md",
        probes=_escape_probes(),
        node_cost="security_file_permission runs on every read and write by every process on the node, and the "
        "policy's program runs on each of them before its podSelector is checked; MAX_PER_HOOK bounds how many",
    ),
    "node-persistence": Template(
        "node-persistence",
        trigger="a write the kernel is about to let through (security_file_permission, MAY_WRITE in its mask) to a "
        "file where the node runs code at boot or on a schedule: a path starting with "
        + ", ".join(PERSISTENCE_PATHS)
        + ", or ending with "
        + ", ".join(PERSISTENCE_SUFFIXES),
        action="Override argError -1 and Sigkill",
        kills="the writing process is killed (Sigkill)",
        prevents="Override makes security_file_permission return -EPERM, so the write does not happen; the file may "
        "already have been created empty by the open, which security_file_permission does not see",
        false_positives=(
            "LOUD: Tetragon reports the path as the process sees it, so a write to the container's own file of the "
            "same name matches too: an image that ships cron, a systemd unit directory or an SSH authorized_keys and "
            "writes it at start. Not generated unless named",
            "not seen: a file written elsewhere and moved in with rename (security_file_permission is not called for "
            "a rename), an mmap write, and a node directory a hostPath mounts elsewhere in the pod (such a pod is "
            "found not contained, and given no policy)",
        ),
        source="cilium/tetragon examples/quickstart/file_monitoring_enforce.yaml, "
        "examples/tracingpolicy/filename_monitoring.yaml, docs/content/en/docs/use-cases/filename-access.md",
        probes=_persistence_probes(),
        default=False,
        node_cost="security_file_permission runs on every read and write by every process on the node, and the "
        "policy's program runs on each of them before its podSelector is checked; MAX_PER_HOOK bounds how many",
    ),
    "reverse-shell": Template(
        "reverse-shell",
        trigger="a shell or interpreter whose standard streams are a network socket",
        action="none: monitor only",
        kills="no",
        prevents="no",
        false_positives=(),
        source="",
        refusal="reverse-shell indicators are monitor only: a reverse shell is recognised by heuristics (a shell whose "
        "standard streams are a socket, a connect from a shell or an interpreter) that kubectl exec sessions, exec "
        "probes and ordinary scripts also match, so a kill would take down healthy pods on a false positive; and "
        "Sigkill does not stop the connection it is sent in (Tetragon docs/concepts/enforcement). Watch for it with "
        "posture tripwires and read it back with posture contain --sensor-events",
        default=False,
    ),
}
#: Every template that may be generated, and the ones generated when --enforce-template is not given.
ELIGIBLE = tuple(name for name, t in TEMPLATES.items() if not t.refusal)
DEFAULT_TEMPLATES = tuple(name for name in ELIGIBLE if TEMPLATES[name].default)


def override_problem(probe: dict[str, Any]) -> str | None:
    """Why Tetragon would refuse, or not honour, an Override on this kprobe, or None. Tetragon's own rule
    (pkg/sensors/tracing/generickprobe.go validateOverride): Override is accepted only on a syscall
    (bpf_override_return, a kernel built with CONFIG_BPF_KPROBE_OVERRIDE) or on a `security_` hook (fmod_ret, Linux
    5.7 or later), and on a `security_` hook only with a non-zero argError (selectors.md, Override action)."""
    overrides = [
        a for s in probe.get("selectors") or [] for a in s.get("matchActions") or [] if a.get("action") == "Override"
    ]
    if not overrides:
        return None
    call = str(probe.get("call", ""))
    if call.startswith("security_") and probe.get("syscall") is False:
        if any(not a.get("argError") for a in overrides):
            return f"Override on {call} with argError 0 would let the call run: fmod_ret treats 0 as 'call it'"
        return None
    if probe.get("syscall") is True:
        return None
    return (
        f"{call} is neither a syscall nor a security_ hook, and Tetragon overrides only those (an error-injectable "
        "function or a security_ hook): it would refuse this policy, and a Sigkill alone does not prevent the call"
    )


def template_problem(t: Template) -> str | None:
    """Why this template may not be generated with --enforce, or None. Never downgraded: a template whose Override does
    not qualify is refused whole, not written as a Sigkill and called prevention."""
    if t.refusal:
        return t.refusal
    if not t.probes:
        return f"{t.name} has no hook to enforce on"
    for probe in t.probes:
        why = override_problem(probe)
        if why:
            return f"{t.name}: {why}"
        for selector in probe.get("selectors") or []:
            actions = {a.get("action") for a in selector.get("matchActions") or []}
            if "Override" not in actions:
                return (
                    f"{t.name}: a selector on {probe.get('call')} enforces without Override; Sigkill alone does not "
                    "stop the operation it is sent in (Tetragon docs/concepts/enforcement)"
                )
    return None


def choose_templates(names: str | None) -> tuple[str, ...]:
    """The templates --enforce-template names (comma-separated), in catalogue order; the default ones when None.
    ConfigError on a name that is not a template, or on one that may not be enforced, with the reason."""
    if names is None:
        chosen = list(DEFAULT_TEMPLATES)
    else:
        given = [n.strip() for n in names.split(",")]
        if not all(given):
            raise ConfigError("--enforce-template takes template names separated by commas: " + ", ".join(TEMPLATES))
        unknown = sorted({n for n in given if n not in TEMPLATES})
        if unknown:
            raise ConfigError(
                f"--enforce-template: {_safe(', '.join(unknown))} is not a reviewed template; the templates are "
                + ", ".join(TEMPLATES)
            )
        chosen = [n for n in TEMPLATES if n in given]
    for name in chosen:
        why = template_problem(TEMPLATES[name])
        if why:
            raise ConfigError(f"runtime enforcement policy generation refused for {name}: {why}")
    return tuple(chosen)


_LABEL_KEY = re.compile(
    r"^(?:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}"
    r"[A-Za-z0-9])?\Z"
)
_LABEL_VALUE = re.compile(r"^(?:(?:[A-Za-z0-9][-A-Za-z0-9_.]{0,61})?[A-Za-z0-9])?\Z")
_PLAIN = re.compile(r"^[A-Za-z0-9][-A-Za-z0-9_./#\[\]]{0,600}\Z")


def _safe(text: str) -> str:
    """Text from the input, as it may be shown in a message: as it is when it is plain, else JSON-quoted (one line)."""
    return text if _PLAIN.match(text) else json.dumps(text)[:200]


def _identity(ref: str, site: Any) -> tuple[tuple[str, str, str] | None, str]:
    """(kind, namespace, name) as the manifest states them, or (None, why kube-noob will not write them). Checked for
    every reviewed workload before anything else, its verdict included: nothing from the input reaches the file, a
    comment or a message until it is a plain Kubernetes name (rt31 H1)."""
    meta = site.obj.get("metadata") if isinstance(site.obj.get("metadata"), dict) else {}
    kind, ns, name = site.obj.get("kind"), meta.get("namespace"), meta.get("name")
    if not isinstance(ns, str) or not ns:
        # Never `default`: a policy in a namespace the manifest did not state is a scope nobody reviewed (rt31 M5).
        return None, "its namespace is not stated, and kube-noob does not assume one for an enforcement policy"
    if not (isinstance(name, str) and _NAME.match(ns) and _NAME.match(name) and isinstance(kind, str)):
        return None, "its namespace or name is not a plain Kubernetes name, so kube-noob will not write it"
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,62}", kind):
        return None, "its kind is not a plain Kubernetes kind"
    if ref != f"{kind}/{ns}/{name}" and "[" not in ref:
        return None, "the input holds two objects of this name, so which one was reviewed is not known"
    if "[" in ref or not site.template.labels_complete:
        return None, "an operator sets this pod's labels from objects the input does not hold"
    return (kind, ns, name), ""


def _match_labels(kind: str, ref: str, site: Any) -> tuple[dict[str, str], str]:
    """The workload's podSelector, as matchLabels only, and where it came from; or ({}, why not). A controller is
    scoped by its own selector and nothing else (immutable on a Deployment, so a rollout that changes the template's
    labels does not move the policy off its pods; rt31 L2); a Pod by its own labels."""
    obj = site.obj
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    if kind == "Pod":
        meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        labels, origin = meta.get("labels"), f"the labels of {ref}"
    else:
        selector = spec.get("selector")
        if isinstance(selector, dict) and ("matchLabels" in selector or "matchExpressions" in selector):
            if selector.get("matchExpressions"):
                return {}, "its selector has matchExpressions; kube-noob writes a podSelector of matchLabels only"
            labels, origin = selector.get("matchLabels"), f"spec.selector.matchLabels of {ref}"
        elif isinstance(selector, dict) and selector:
            labels, origin = selector, f"spec.selector of {ref}"  # a ReplicationController's or DeploymentConfig's map
        else:
            return {}, (
                "it states no selector of its own (a Job's or CronJob's is generated by the API server), and a "
                "controller is scoped only by its own selector, never by its template's labels"
            )
    if not isinstance(labels, dict) or not labels:
        return {}, "it has no labels to select its pods by, and a namespace-wide policy is not this workload's scope"
    for k, v in labels.items():
        if not isinstance(k, str) or not isinstance(v, str):
            # True would be written as 'True' and select nothing the API server would label (rt31 L1).
            return {}, f"its selector label {_safe(str(k))} has a value that is not a string"
        if not (_LABEL_KEY.match(k) and _LABEL_VALUE.match(v)):
            return {}, f"its selector label {_safe(k)} is not a plain Kubernetes label, so kube-noob will not write it"
    return dict(sorted(labels.items())), origin


def _scope(ref: str, kind: str, ns: str, site: Any, others: list[tuple[str, Any]]) -> tuple[dict[str, Any] | None, str]:
    """(scope, "") or (None, why the scope cannot be established)."""
    from kube_noob.audit.podspec import selector_decides

    labels, origin = _match_labels(kind, ref, site)
    if not labels:
        return None, origin
    selector = {"matchLabels": labels}
    if selector_decides(selector, site.template) is not True:
        return None, f"{origin} does not select its own pods"
    shared = sorted(
        other_ref
        for other_ref, other in others
        if other_ref != ref and ap._ns(other.obj) == ns and selector_decides(selector, other.template) is not False
    )
    if shared:
        return None, (
            f"its selector ({_shown(labels)}) also selects the pods of {', '.join(_safe(s) for s in shared[:5])}"
            + (f" and {len(shared) - 5} more" if len(shared) > 5 else "")
            + ": the policy's scope would not be this workload's alone"
        )
    return {"podSelector": selector, "origin": origin}, ""


def _injected(site: Any, namespaces: dict[str, dict[str, Any]], ns: str) -> str:
    """Why this workload's pods get containers nobody reviewed, or "": a mesh injects an init container and a proxy at
    admission, and a pod in its own user namespace may ask the kernel for modules for what it does inside it."""
    spec = site.spec
    if spec.get("hostUsers") is False:
        return (
            "it runs in its own user namespace (hostUsers: false), where the kernel loads modules on request for what "
            "the pod may do inside it (a mount, a socket)"
        )
    nsobj = namespaces.get(ns, {})
    marks = {
        **_strs(nsobj.get("labels")),
        **_strs(nsobj.get("annotations")),
        **site.template.labels(),
        **_template_annotations(site),
    }
    for key in _MESH_KEYS:
        if key in marks and (key == "istio.io/rev" or str(marks[key]).lower() not in _MESH_OFF):
            return f"a service mesh injects containers into its pods ({key}), and they were not reviewed"
    names = {
        str(c.get("name")) for k in ("initContainers", "containers") for c in spec.get(k) or [] if isinstance(c, dict)
    }
    if names & _MESH_CONTAINERS:
        return f"it carries a service mesh's injected container ({sorted(names & _MESH_CONTAINERS)[0]})"
    return ""


def _strs(value: Any) -> dict[str, str]:
    return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}


def _template_annotations(site: Any) -> dict[str, str]:
    from kube_noob.yamlio import get_path

    path = ("metadata",) if site.obj.get("kind") == "Pod" else site.template.template_metadata_path
    meta = get_path(site.obj, path) if path is not None else None
    return _strs(meta.get("annotations")) if isinstance(meta, dict) else {}


def _belonging(named: list[tuple[str, Any]]) -> dict[str, set[str]]:
    """ref -> the workloads in the input it is a ReplicaSet, Job or Pod of, by ownerReferences, or for a controller
    the input does not hold by the pod names the one above would generate (as the canary places pods, G513)."""
    from kube_noob.containment import canary, runtime

    w = runtime._Workloads(named)
    controllers = runtime._Workloads([(r, s) for r, s in named if s.obj.get("kind") != "Pod"])
    by_ref = dict(named)
    return {ref: canary._owners(site.obj, w, by_ref, controllers) - {ref} for ref, site in named}


def _shown(labels: dict[str, str]) -> str:
    return ",".join(f"{k}={v}" for k, v in labels.items())


def _policy_name(template: str, kind: str, name: str) -> str:
    base = f"kube-noob-{template}-{kind.lower()}-{name}"
    if len(base) <= 253:
        return base
    return base[:236].rstrip("-.") + "-" + hashlib.sha256(base.encode()).hexdigest()[:16]


#: What every node-persistence TracingPolicyNamespaced's name starts with; its event carries it as `policy_name`.
PERSIST_POLICY_PREFIX = "kube-noob-node-persistence-"


def persistence_policy(ref: str) -> str:
    """The name `--enforce-template node-persistence` gives the workload's policy (read back by `posture contain`)."""
    kind, _, rest = ref.partition("/")
    return _policy_name("node-persistence", kind, rest.partition("/")[2])


def _policy(
    t: Template, ref: str, ident: tuple[str, str, str], scope: dict[str, Any], digest: str, mode: str
) -> dict[str, Any]:
    from kube_noob import __version__

    kind, ns, name = ident
    pname = _policy_name(t.name, kind, name)
    sel = _shown(scope["podSelector"]["matchLabels"])
    acting = mode == "enforce"
    probes: list[dict[str, Any]] = copy.deepcopy(list(t.probes))
    if not acting:
        probes = [_monitored(probe) for probe in probes]
    annotations = {
        "generated-by": f"kube-noob {__version__} runtime enforcement policy generation",
        "input-digest": f"sha256:{digest}",
        "workload": ref,
        "verdict": "contained",
        "template": t.name,
        "mode": mode,
        "trigger": t.trigger,
        "confirm-mode": _CONFIRM_MODE,
        "scope": f"TracingPolicyNamespaced in namespace {ns}, podSelector {sel} (from {scope['origin']}); no host "
        f"processes, no other namespace; {_SCOPE_CHECKED}",
        "validate-scope": f"kubectl get pods -n {ns} -l {sel}",
        "action": t.action
        if acting
        else f"none in this file (monitor mode): a match is posted as an event; --enforce-mode enforce writes: "
        f"{t.action}",
        "kills-process": t.kills
        if acting
        else f"no: this file carries no Sigkill (monitor mode); --enforce-mode enforce writes one: {t.kills}",
        "prevents-operation": t.prevents
        if acting
        else f"no: this file carries no Override (monitor mode); --enforce-mode enforce writes one: {t.prevents}",
        "prerequisites": "; ".join((*t.prerequisites, *_PREREQUISITES)),
        "false-positive-risks": "; ".join(t.false_positives),
        "source": t.source,
        **({"node-cost": t.node_cost} if t.node_cost else {}),
        "promote": "reviewed in monitor mode first; re-run with --enforce-mode enforce to write policy-mode enforce"
        if not acting
        else "written in enforce mode; set policy-mode to monitor to stop the actions without removing the policy",
        "rollback": f"kubectl delete tracingpoliciesnamespaced.cilium.io {pname} -n {ns}",
    }
    return {
        "apiVersion": TP_API_VERSION,
        "kind": TP_KIND,
        "metadata": {
            "name": pname,
            "namespace": ns,
            "annotations": {ANNOTATION + k: v for k, v in annotations.items()},
        },
        "spec": {
            "podSelector": copy.deepcopy(scope["podSelector"]),
            "options": [dict(_MULTI_OFF), {"name": "policy-mode", "value": mode}],
            "kprobes": probes,
        },
    }


def _monitored(probe: dict[str, Any]) -> dict[str, Any]:
    """The probe with every action taken out: each selector keeps what it matches and posts its event; a selector
    that only acted is dropped, and a probe left with none posts every call of its hook (as Tetragon's own
    monitor-kernel-modules.yaml hooks security_kernel_module_request)."""
    out = dict(probe)
    kept = [{k: v for k, v in sel.items() if k != "matchActions"} for sel in probe.get("selectors") or []]
    kept = [sel for sel in kept if sel]
    if kept:
        out["selectors"] = kept
    else:
        out.pop("selectors", None)
    return out


def _schema() -> dict[str, Any]:
    from importlib import resources

    text = resources.files("kube_noob.containment").joinpath("tetragon_tracingpolicynamespaced.schema.json")
    loaded: dict[str, Any] = sanitize.loads_bounded(text.read_text(encoding="utf-8"))
    return loaded


_DNS_SUBDOMAIN = re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*\Z")
_REQUIRED_ANNOTATIONS = (
    "generated-by",
    "input-digest",
    "verdict",
    "mode",
    "confirm-mode",
    "trigger",
    "scope",
    "action",
    "kills-process",
    "prevents-operation",
    "prerequisites",
    "false-positive-risks",
    "rollback",
)


def validate_policy(policy: dict[str, Any], *, verdict: bool = True) -> list[str]:
    """Every reason this policy is not one kube-noob may write: the vendored TracingPolicyNamespaced schema (pruned
    from Tetragon's CRD to the fields written here, unknown fields refused, since the API server would drop one
    without a word), and what the schema cannot say: the kind, a namespace, a non-empty podSelector, an explicit
    `syscall` on every hook, an Override Tetragon would accept, the options it needs, and a mode the annotations and
    the option agree on. ``verdict=False`` is for a policy that is not generated from a verdict (the monitor-only
    executable allowlist of `posture harden`, G530): it need not carry the verdict annotation, and one it does carry
    is held to the same rule."""
    from jsonschema import Draft7Validator

    problems = [
        f"{'.'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}"
        for e in sorted(Draft7Validator(_schema()).iter_errors(policy), key=lambda e: list(map(str, e.absolute_path)))
    ]
    meta: dict[str, Any] = policy["metadata"] if isinstance(policy.get("metadata"), dict) else {}
    spec: dict[str, Any] = policy["spec"] if isinstance(policy.get("spec"), dict) else {}
    if policy.get("apiVersion") != TP_API_VERSION or policy.get("kind") != TP_KIND:
        problems.append(f"not a {TP_API_VERSION} {TP_KIND}: node-wide policies are never generated")
    name, ns = str(meta.get("name", "")), str(meta.get("namespace", ""))
    if not (len(name) <= 253 and _DNS_SUBDOMAIN.match(name)):
        problems.append(f"metadata.name {_safe(name)} is not a DNS subdomain name")
    if not _NAME.match(ns):
        problems.append("metadata.namespace is not a plain Kubernetes name")
    annotations = meta.get("annotations")
    if not isinstance(annotations, dict) or any(not isinstance(v, str) for v in annotations.values()):
        problems.append("metadata.annotations is not a map of strings")  # an empty map is caught as lacking below
        annotations = {}
    elif missing := sorted(
        {ANNOTATION + k for k in _REQUIRED_ANNOTATIONS if verdict or k != "verdict"} - set(annotations)
    ):
        problems.append(f"metadata.annotations lacks {', '.join(missing)}")
    if annotations.get(ANNOTATION + "verdict", "contained") != "contained":
        problems.append("a policy is generated only for a workload whose verdict is contained")
    if not (isinstance(spec.get("podSelector"), dict) and spec["podSelector"].get("matchLabels")):
        problems.append("spec.podSelector.matchLabels is empty: the policy would select every pod in the namespace")
    options = [o for o in spec.get("options") or [] if isinstance(o, dict)]
    modes = [o.get("value") for o in options if o.get("name") == "policy-mode"]
    if (_MULTI_OFF["name"], _MULTI_OFF["value"]) not in {(o.get("name"), o.get("value")) for o in options}:
        problems.append("spec.options lacks disable-kprobe-multi")
    if len(modes) != 1 or modes[0] not in MODES:
        problems.append(f"spec.options must state policy-mode once, as one of {', '.join(MODES)}")
    elif annotations.get(ANNOTATION + "mode", modes[0]) != modes[0]:
        problems.append("the mode annotation and the policy-mode option disagree")
    elif modes[0] == "monitor":
        acting = sorted(
            {
                str(a.get("action"))
                for probe in spec.get("kprobes") or []
                if isinstance(probe, dict)
                for sel in probe.get("selectors") or []
                if isinstance(sel, dict)
                for a in sel.get("matchActions") or []
                if isinstance(a, dict) and a.get("action") in _ENFORCING_ACTIONS
            }
        )
        if acting:
            problems.append(
                f"a monitor policy carries {', '.join(acting)}: a Tetragon that does not know policy-mode would run it"
            )
    for i, probe in enumerate(spec.get("kprobes") or []):
        if not isinstance(probe, dict):
            continue
        if "syscall" not in probe:
            problems.append(f"spec.kprobes.{i}: syscall is not written, and the CRD defaults it to true")
        why = override_problem(probe)
        if why:
            problems.append(f"spec.kprobes.{i}: {why}")
    return problems


def canonical_digest(docs: list[Any]) -> str:
    """The input's digest whatever order its documents came in (rt31 L4)."""
    each = sorted(json.dumps(d, sort_keys=True, default=str) for d in docs)
    return hashlib.sha256(json.dumps(each).encode()).hexdigest()


def compile_enforcement(
    docs: list[Any],
    prof: profile.Profile,
    templates: tuple[str, ...],
    *,
    mode: str = DEFAULT_MODE,
    canary: str | None = None,
) -> dict[str, Any]:
    """Runtime enforcement policies for the reviewed workloads: one TracingPolicyNamespaced per workload and template,
    for every workload whose verdict is contained. Under ``refused``: a workload whose identity or scope cannot be
    established -- the command refuses the whole run then, so no file leaves a reviewed workload out unseen. Under
    ``notGenerated``, listed: a workload whose verdict is not contained, or whose pods get containers nobody
    reviewed. ConfigError when a template may not be enforced, or a hook would carry more than MAX_PER_HOOK."""
    if mode not in MODES:
        raise ConfigError(f"--enforce-mode is one of {', '.join(MODES)}")
    for name in templates:
        why = template_problem(TEMPLATES[name])
        if why:
            raise ConfigError(f"runtime enforcement policy generation refused for {name}: {why}")
    digest = canonical_digest(docs)
    report = assess.assess_documents(docs, prof, input_digest=digest)
    verdicts = {w["workload"]: w["verdict"] for w in report["workloads"]}
    data = [d for d in docs if isinstance(d, dict)]
    namespaces = {
        str(d["metadata"]["name"]): d["metadata"]
        for d in data
        if d.get("kind") == "Namespace" and isinstance(d.get("metadata"), dict) and d["metadata"].get("name")
    }
    every = ap._sites(ap.Inventory.from_documents(data), owned=True)
    named = sorted(zip(network._refs(every), every, strict=True), key=lambda rs: rs[0])
    belongs = _belonging(named)
    policies: list[dict[str, Any]] = []
    not_generated: list[dict[str, str]] = []
    refused: list[dict[str, str]] = []
    for ref, site in named:
        if belongs[ref]:
            # A ReplicaSet or Pod of a controller in the input: the controller's policy, by its selector, is its.
            continue
        ident, why = _identity(ref, site)
        if ident is None:
            refused.append({"workload": ref, "reason": why})
            continue
        verdict = verdicts.get(ref)
        if verdict != "contained":
            not_generated.append(
                {
                    "workload": ref,
                    "reason": "already not contained: the ledger's cuts are the work, not enforcement"
                    if verdict == "not-contained"
                    else f"its verdict is {verdict or 'not reached'}, not contained: enforcement is generated only "
                    "where the verdict holds",
                }
            )
            continue
        injected = _injected(site, namespaces, ident[1])
        if injected:
            not_generated.append({"workload": ref, "reason": injected})
            continue
        chosen = list(templates)
        if "module-autoload" in chosen and ident[1] not in namespaces:
            # A mesh is turned on for a namespace on its Namespace object: absent, it cannot be ruled out (rt33 M2).
            chosen.remove("module-autoload")
            not_generated.append(
                {
                    "workload": ref,
                    "template": "module-autoload",
                    "reason": "its Namespace object is not in the input, so mesh injection cannot be ruled out",
                }
            )
        others = [(r, o) for r, o in named if r != ref and ref not in belongs[r]]
        scope, why = _scope(ref, ident[0], ident[1], site, others)
        if scope is None:
            refused.append({"workload": ref, "reason": why})
            continue
        for name in chosen:
            policy = _policy(TEMPLATES[name], ref, ident, scope, report["inputDigest"], mode)
            problems = validate_policy(policy)
            if problems:
                raise KubeNoobError(f"a generated policy failed its own validation, refused: {problems[0]}")
            policies.append({"workload": ref, "template": name, "policy": policy})
    hooks: dict[str, int] = {}
    for p in policies:
        for probe in p["policy"]["spec"]["kprobes"]:
            hooks[probe["call"]] = hooks.get(probe["call"], 0) + 1
    over = {call: n for call, n in sorted(hooks.items()) if n > MAX_PER_HOOK}
    if over:
        raise ConfigError(
            "runtime enforcement policy generation refused: "
            + ", ".join(f"{n} policies on {call}" for call, n in over.items())
            + f", over kube-noob's limit of {MAX_PER_HOOK} per kernel function (each is a program on that function's "
            "BPF trampoline, which holds 38 of every kind together, and each runs on its hot path). Review fewer "
            "workloads with -f, or fewer templates with --enforce-template"
        )
    return {
        "schema": ENFORCE_SCHEMA,
        "engine": "tetragon",
        "mode": mode,
        "inputDigest": report["inputDigest"],
        "verdict": report["verdict"],
        "templates": list(templates),
        "policies": policies,
        "policiesPerHook": dict(sorted(hooks.items())),
        "notGenerated": not_generated,
        "refused": refused,
        "applied": False,
        "note": "written and never applied: kube-noob applies nothing and contacts no cluster",
        **({"canary": _canary(data, canary, report["inputDigest"])} if canary is not None else {}),
    }


ENFORCE_HEADER = (
    "kube-noob runtime enforcement policy generation: Tetragon TracingPolicyNamespaced files.\n"
    "NOTHING HERE HAS BEEN APPLIED. kube-noob never applies a policy and never contacts a cluster.\n"
    "Written with --enforce-mode enforce, each policy below can KILL a process (Sigkill) and make a kernel call fail\n"
    "(Override) in the pods it selects. Written in monitor mode (the default), a policy carries no Sigkill and no\n"
    "Override at all, so it cannot act on any Tetragon version, and it says policy-mode monitor as well.\n"
    "After applying, run `tetra tracingpolicy list` and confirm each policy's MODE; `tetra tracingpolicy add --mode`\n"
    "and `tetra tp set-mode` override a policy's own policy-mode.\n"
    "Scope was checked against the objects given only: a DaemonSet, StatefulSet or Pod with the same labels in a\n"
    "policy's namespace that was not given is selected too. Run each policy's validate-scope command first.\n"
    "Cost: a security_file_permission policy (escape-writes) runs on every read and write by every process on the\n"
    "node, before its podSelector is checked.\n"
    "Promotion path, never automatic: monitor (`posture tripwires` without --enforce, then this file as written in\n"
    "monitor mode) -> review the matches (`posture contain --sensor-events`) -> validate the scope (each policy's\n"
    "validate-scope annotation) -> approve -> re-run with --enforce-mode enforce and apply that file.\n"
    "Roll back: delete the policy (each policy's rollback annotation is the command).\n"
)


def _comment(text: str) -> str:
    """Every line of ``text`` as a YAML comment. ``splitlines`` breaks on every line break YAML knows (\\r, \\x85,
    \\u2028, \\u2029) and more, so no character in it can end the comment and start a document (rt31 H1)."""
    return "".join(f"# {line}\n" for line in text.splitlines() or [""])


def render_enforcement(doc: dict[str, Any]) -> str:
    """The policies as one YAML stream, header first, each policy after a comment that says what it does. Refused
    (KubeNoobError) unless the stream parses back to exactly the generated policies, so no text path can put a
    document in the file that kube-noob did not generate and validate (rt31 H1)."""
    from kube_noob import __version__

    out = [
        _comment(ENFORCE_HEADER),
        _comment(
            f"Mode: policy-mode {doc['mode']}"
            + (
                " (monitor first: Tetragon reports and does not act; re-run with --enforce-mode enforce after the "
                "matches were reviewed)."
                if doc["mode"] == "monitor"
                else " (Tetragon acts: Sigkill and Override run)."
            )
        ),
        _comment(f"Generated by kube-noob {__version__} from input sha256:{doc['inputDigest']}."),
    ]
    out += [
        _comment(
            f"Not generated: {n['workload']}"
            + (f" ({n['template']})" if n.get("template") else "")
            + f": {n['reason']}."
        )
        for n in doc["notGenerated"]
    ]
    witness = doc.get("canary")
    if witness:
        out.append(
            _comment(
                f"Canary {witness['nonce']}: run once on each node, then give Tetragon's export to `kube-noob posture "
                f"contain --sensor-events FILE --canary {witness['nonce']}`. It is a shell no-op: it loads no module "
                "and writes no file, so no policy here matches it. Nothing exempts it by name or path, which a payload "
                "could copy."
            )
            + "".join(_comment(f"  node {f['node']}: {f['command']}") for f in witness["fire"])
            + (
                ""
                if witness["fire"]
                else _comment("  (the input names no node for any pod: export the Pods with their status)")
            )
        )
    for p in doc["policies"]:
        meta = p["policy"]["metadata"]
        notes = {k.removeprefix(ANNOTATION): v for k, v in meta["annotations"].items()}
        out.append(
            "---\n"
            + _comment(
                f"Policy {meta['name']} in namespace {meta['namespace']}, for {p['workload']} ({p['template']}).\n"
                f"mode: policy-mode {notes['mode']}\n"
                f"trigger: {notes['trigger']}\n"
                f"scope: {notes['scope']}\n"
                f"action: {notes['action']}\n"
                f"kills the process: {notes['kills-process']}\n"
                f"prevents the operation: {notes['prevents-operation']}\n"
                f"prerequisites: {notes['prerequisites']}\n"
                f"false-positive risks: {notes['false-positive-risks']}\n"
                f"generated by: {notes['generated-by']}, input {notes['input-digest']}\n"
                f"rollback: {notes['rollback']}"
            )
            + yaml.dump(p["policy"], Dumper=_PolicyDumper, sort_keys=False, default_flow_style=False, width=4096)
        )
    text = "".join(out)
    _holds_only_the_policies(text, doc)
    return text


def _holds_only_the_policies(text: str, doc: dict[str, Any]) -> None:
    """The last word on the file: it parses to exactly the policies generated and validated, in order, every one a
    TracingPolicyNamespaced -- whatever any comment, header or future text path wrote around them."""
    try:
        parsed = [d for d in sanitize.safe_load_all_bounded(text) if d is not None]
    except (yaml.YAMLError, sanitize.YamlTooDeep) as exc:
        why = sanitize.yaml_problem(exc)
        raise KubeNoobError(f"the enforcement file does not parse back, refused: {why}") from None
    expected = [p["policy"] for p in doc["policies"]]
    if parsed != expected or any(not isinstance(d, dict) or d.get("kind") != TP_KIND for d in parsed):
        raise KubeNoobError(
            "the enforcement file does not hold exactly the generated policies, refused: "
            f"{len(parsed)} document(s) where {len(expected)} TracingPolicyNamespaced were generated"
        )
    nodes = [n for n in yaml.compose_all(text) if n is not None]
    for node, policy in zip(nodes, expected, strict=True):
        why = _typed_as_written(node, policy, "")
        if why:
            raise KubeNoobError(f"the enforcement file would not load as written under YAML 1.1, refused: {why}")


class _PolicyDumper(TerminalSafeDumper):
    """Every string double-quoted, keys and values alike, so no YAML 1.1 loader types one as a bool, a number or
    null (rt33 H1). Only the policies are written through it; the Falco rules keep their own writer, byte for byte."""


def _quoted_str(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style='"')


_PolicyDumper.add_representer(str, _quoted_str)

#: The YAML 1.1 implicit types a plain scalar takes in sigs.k8s.io/yaml, which kubectl and Tetragon load a policy
#: with (go-yaml v2's YAML 1.1 resolver). From the YAML 1.1 type pages (https://yaml.org/type/bool.html, int.html,
#: float.html, null.html; written from them, not fetched this session), widened to what go-yaml v2 also accepts: Go's
#: base prefixes (0o, 0b, 0x in either case, through strconv.ParseInt with base 0) and an exponent without a dot
#: (strconv.ParseFloat), which rt33 saw load as numbers.
_YAML11 = (
    ("bool", re.compile(r"y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF")),
    ("null", re.compile(r"~|null|Null|NULL|")),
    (
        "int",
        re.compile(
            r"[-+]?(?:0[bB][0-1_]+|0[oO]?[0-7_]+|0|[1-9][0-9_]*|0[xX][0-9a-fA-F_]+|[1-9][0-9_]*(?::[0-5]?[0-9])+)"
        ),
    ),
    (
        "float",
        re.compile(
            r"[-+]?(?:[0-9][0-9_]*)?\.[0-9_]*(?:[eE][-+]?[0-9]+)?|[-+]?[0-9][0-9_]*[eE][-+]?[0-9]+"
            r"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)"
        ),
    ),
)


def yaml11_type(plain: str) -> str:
    """What a YAML 1.1 loader makes of this plain (unquoted) scalar: bool, null, int, float, or str."""
    for name, pattern in _YAML11:
        if pattern.fullmatch(plain):
            return name
    return "str"


def _typed_as_written(node: Any, value: Any, where: str) -> str:
    """Why ``node`` (as composed from the emitted text) would not load as ``value`` under YAML 1.1, or "". A string
    must be quoted; a plain scalar must be one whose YAML 1.1 type is the value's own (a bool written plain must read
    as a bool, an int as an int)."""
    if isinstance(node, yaml.MappingNode) and isinstance(value, dict):
        for key_node, value_node in node.value:
            key = key_node.value
            if key_node.style is None:
                return f"{where or '(root)'}: the key {key!r} is not quoted"
            why = _typed_as_written(value_node, value.get(key), f"{where}.{key}" if where else key)
            if why:
                return why
        return ""
    if isinstance(node, yaml.SequenceNode) and isinstance(value, list):
        for i, (item, item_value) in enumerate(zip(node.value, value, strict=True)):
            why = _typed_as_written(item, item_value, f"{where}.{i}")
            if why:
                return why
        return ""
    if isinstance(node, yaml.ScalarNode):
        if isinstance(value, str):
            return "" if node.style in ('"', "'") else f"{where}: the string {value!r} is not quoted"
        wanted = "bool" if isinstance(value, bool) else "int" if isinstance(value, int) else "?"
        if node.style is not None or yaml11_type(node.value) != wanted:
            return f"{where}: {node.value!r} would load as {yaml11_type(node.value)}, not {wanted}"
        return ""
    return f"{where}: an unexpected node"
