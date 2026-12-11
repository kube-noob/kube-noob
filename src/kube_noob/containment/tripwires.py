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

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.containment import assess, network, profile
from kube_noob.errors import ConfigError, KubeNoobError

SCHEMA = "kube-noob/tripwires v1"
PREFIX = "kube-noob tripwire: "
CNI = "cni-enforces-networkpolicy"
ADMISSION = "admission-sets-restricted-defaults"
NO_TOKEN = "no-token"  # noqa: S105 - the name of a guard, not a credential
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
#: Guards that are facts of the spec or claims of the verdict, not assumptions a profile accepts.
SPEC_GUARDS = frozenset({NO_TOKEN, NODE, KERNEL})
#: Files a write to which runs code on the node: the cgroup v1 release agent, the core dump pipe, the module loader,
#: hotplug and poweroff helper paths, a binfmt_misc handler, and the SysRq trigger.
ESCAPE_WRITES = (
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/proc/sys/kernel/hotplug",
    "/proc/sys/kernel/poweroff_cmd",
    "/proc/sys/fs/binfmt_misc/register",
    "/proc/sysrq-trigger",
    "/sys/kernel/uevent_helper",
)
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
TOKEN_DIRS = ("/var/run/secrets/kubernetes.io/serviceaccount/", "/run/secrets/kubernetes.io/serviceaccount/")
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
        NO_TOKEN: (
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
            guards.append(NO_TOKEN)
        guards += [NODE, KERNEL]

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


GUARDS = frozenset({CNI, ADMISSION, NO_TOKEN, NODE, KERNEL})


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
                "(k8s.ns.name=%k8s.ns.name k8s.pod.name=%k8s.pod.name proc.cmdline=%proc.cmdline)"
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
# the same reviewed workloads the tripwires above are compiled for. It writes text: nothing here applies a policy or
# reads a cluster, and without `--enforce` nothing above changes by a byte. Every Tetragon fact below was read from
# cilium/tetragon at 7b8d2bd81c00a3dcdfb2a887569d60a3df06864e (2026-12-11); the path is cited where it is used.

ENFORCE_SCHEMA = "kube-noob/enforcement-policies v1"
TP_API_VERSION = "cilium.io/v1alpha1"
TP_KIND = "TracingPolicyNamespaced"
#: The annotation prefix every generated policy carries its provenance and semantics under.
ANNOTATION = "kube-noob.io/"
#: kernel_read_file_id READING_MODULE and kernel_load_data_id LOADING_MODULE are both 2 (include/linux/
#: kernel_read_file.h; Tetragon's examples/tracingpolicy/modules-nohost.yaml matches "2" on both).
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
#: Every option a generated policy carries. Tetragon refuses an Override on a security_ hook while kprobe_multi is in
#: use ("can't override ... with kprobe_multi, use --disable-kprobe-multi option": generickprobe.go validateOverride,
#: and useMulti is on wherever the kernel has kprobe_multi), so the policy turns it off for itself
#: (docs/concepts/tracing-policy/options.md). policy-mode is stated rather than left to the default, so the file says
#: what it does (docs/concepts/tracing-policy/mode.md; "enforce" and "monitor" are the values pkg/tracingpolicy/mode.go
#: parses).
_OPTIONS = ({"name": "disable-kprobe-multi", "value": "1"}, {"name": "policy-mode", "value": "enforce"})
_PREREQUISITES = (
    "Tetragon's TracingPolicyNamespaced CRD with its OCI runtime hooks installed; without them Tetragon applies a "
    "namespaced policy best-effort from the API server, and a container's first processes can run before it applies "
    "(docs/concepts/tracing-policy/k8s-filtering.md)",
    "Override on a security_ hook: a kernel of 5.7 or later with BTF and BPF modify-return (fmod_ret); Tetragon "
    "refuses the policy where fmod_ret is not available (selectors.md, Override action; generickprobe.go "
    "validateOverride)",
    "kprobe_multi off for this policy: the disable-kprobe-multi option is set",
    "Sigkill: large BPF programs, normally Linux 5.3 or later (selectors.md, Sigkill action)",
)


@dataclass(frozen=True)
class Template:
    """One reviewed enforcement template. ``refusal`` set: it is never generated with --enforce, for that reason."""

    name: str
    trigger: str
    action: str
    kills: str
    prevents: str
    false_positives: tuple[str, ...]
    source: str
    probes: tuple[dict[str, Any], ...] = ()
    refusal: str = ""


def _override_kill() -> list[dict[str, Any]]:
    """Override with the Sigkill beside it, as Tetragon's enforcement concept says to pair them: "sending a SIGKILL
    signal does not always stop the operation ... To ensure the operation is not completed, though, the Signal action
    should be combined with the Override action" (docs/concepts/enforcement/_index.md)."""
    return [{"action": "Override", "argError": _EPERM}, {"action": "Sigkill"}]


def _module_probes() -> tuple[dict[str, Any], ...]:
    """The hooks and selectors of examples/tracingpolicy/modules-nohost.yaml, minus its host-PID-namespace filter: the
    scope here is the pods a podSelector selects, and that filter would exempt a pod run with hostPID."""

    def probe(call: str, args: list[dict[str, Any]], selector: dict[str, Any]) -> dict[str, Any]:
        # `syscall: false` written out: the CRD defaults it to true, which would hook the wrong symbol.
        return {
            "call": call,
            "syscall": False,
            "return": True,
            "args": args,
            "returnArg": {"index": 0, "type": "int"},
            "selectors": [selector],
        }

    return (
        probe(
            "security_kernel_read_file",
            [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
            {
                "matchArgs": [{"index": 1, "operator": "Equal", "values": [_MODULE_ID]}],
                "matchActions": _override_kill(),
            },
        ),
        probe(
            "security_kernel_load_data",
            [{"index": 0, "type": "int"}],
            {
                "matchArgs": [{"index": 0, "operator": "Equal", "values": [_MODULE_ID]}],
                "matchActions": _override_kill(),
            },
        ),
        # The kernel asking for a module on the process's behalf: the call that needed it fails, the process lives.
        probe(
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


TEMPLATES: dict[str, Template] = {
    "module-load": Template(
        "module-load",
        trigger="a process in a selected pod asks the kernel to load a kernel module: finit_module "
        "(security_kernel_read_file, id READING_MODULE), init_module (security_kernel_load_data, id LOADING_MODULE), "
        "or a call that makes the kernel request one (security_kernel_module_request)",
        action="explicit load: Override argError -1 and Sigkill; a module the kernel requests: Override argError -1",
        kills="yes: the process that calls init_module or finit_module is killed (Sigkill); a process whose call made "
        "the kernel request a module is not killed, that call fails",
        prevents="yes: Override makes the security hook return -EPERM, so the kernel does not load the module",
        false_positives=(
            "a pod that loads a module on purpose (a CNI, CSI, VPN or GPU driver agent); such a pod is normally "
            "privileged, found not contained, and given no policy",
            "a pod whose call needs a module the node has not loaded (a socket of an uncommon family, an iptables or "
            "nftables match, a filesystem type): that call fails with EPERM where the kernel would have loaded it",
        ),
        source="cilium/tetragon examples/tracingpolicy/modules-nohost.yaml, "
        "examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml",
        probes=_module_probes(),
    ),
    "escape-writes": Template(
        "escape-writes",
        trigger="a write the kernel is about to let through (security_file_permission, MAY_WRITE in its mask) to a "
        "file whose path ends like a node escape hatch: " + ", ".join(ESCAPE_SUFFIXES),
        action="Override argError -1 and Sigkill",
        kills="yes: the writing process is killed (Sigkill)",
        prevents="yes: Override makes security_file_permission return -EPERM, so the write does not happen",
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
    ),
}
#: Generated when --enforce-template is not given: every template that may be.
ELIGIBLE = tuple(name for name, t in TEMPLATES.items() if not t.refusal)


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
    """The templates --enforce-template names (comma-separated), in catalogue order; every eligible one when None.
    ConfigError on a name that is not a template, or on one that may not be enforced, with the reason."""
    if names is None:
        chosen = list(ELIGIBLE)
    else:
        given = [n.strip() for n in names.split(",")]
        if not all(given):
            raise ConfigError("--enforce-template takes template names separated by commas: " + ", ".join(TEMPLATES))
        unknown = sorted({n for n in given if n not in TEMPLATES})
        if unknown:
            raise ConfigError(
                f"--enforce-template: {', '.join(unknown)} is not a reviewed template; the templates are "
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


def _match_labels(site: Any) -> tuple[dict[str, str], str]:
    """The workload's podSelector, as matchLabels only, and where it came from; or ({}, why not). The controller's own
    selector where it has one (immutable on a Deployment, so a rollout that changes the template's labels does not
    silently move the policy off its pods); otherwise the pod's or the template's labels."""
    obj, kind = site.obj, str(site.obj.get("kind"))
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    selector = spec.get("selector") if kind != "Pod" else None
    if isinstance(selector, dict) and ("matchLabels" in selector or "matchExpressions" in selector):
        if selector.get("matchExpressions"):
            return {}, "its selector has matchExpressions; kube-noob writes a podSelector of matchLabels only"
        labels, origin = selector.get("matchLabels"), "spec.selector.matchLabels"
    elif isinstance(selector, dict) and selector:
        labels, origin = selector, "spec.selector"  # a ReplicationController's or DeploymentConfig's plain map
    else:
        labels, origin = site.template.labels(), "the pod's labels" if kind == "Pod" else "the pod template's labels"
    if not isinstance(labels, dict) or not labels:
        return {}, "it has no labels to select its pods by, and a namespace-wide policy is not this workload's scope"
    out = {str(k): str(v) for k, v in labels.items()}
    bad = sorted(k for k, v in out.items() if not (_LABEL_KEY.match(k) and _LABEL_VALUE.match(v)))
    if bad:
        return {}, f"its selector label {bad[0]!r} is not a plain Kubernetes label, so kube-noob will not write it"
    return dict(sorted(out.items())), origin


def _scope(
    ref: str, site: Any, others: list[tuple[str, Any]], verdict: str | None
) -> tuple[dict[str, Any] | None, str]:
    """(scope, "") or (None, why the scope cannot be established)."""
    from kube_noob.audit.podspec import selector_decides

    ns, name = ap._ns(site.obj), ap._name(site.obj)
    if "#" in ref:
        return None, "the input holds two objects of this name, so which one was reviewed is not known"
    if "[" in ref or not site.template.labels_complete:
        return None, "an operator sets this pod's labels from objects the input does not hold"
    if not (_NAME.match(ns) and _NAME.match(name)):
        return None, "its namespace or name is not a plain Kubernetes name, so kube-noob will not write it"
    labels, origin = _match_labels(site)
    if not labels:
        return None, origin
    selector = {"matchLabels": labels}
    if selector_decides(selector, site.template) is not True:
        return None, f"its {origin} do not select its own pods"
    shared = sorted(
        other_ref
        for other_ref, other in others
        if other_ref != ref and ap._ns(other.obj) == ns and selector_decides(selector, other.template) is not False
    )
    if shared:
        return None, (
            f"its selector ({_shown(labels)}) also selects the pods of {', '.join(shared[:5])}"
            + (f" and {len(shared) - 5} more" if len(shared) > 5 else "")
            + ": the policy's scope would not be this workload's alone"
        )
    return {
        "namespace": ns,
        "podSelector": selector,
        "origin": origin,
        "verdict": verdict or "",
    }, ""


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


def _policy(t: Template, ref: str, scope: dict[str, Any], digest: str) -> dict[str, Any]:
    from kube_noob import __version__

    kind, _, rest = ref.partition("/")
    ns, _, name = rest.partition("/")
    pname = _policy_name(t.name, kind, name)
    sel = _shown(scope["podSelector"]["matchLabels"])
    scope_text = (
        f"TracingPolicyNamespaced in namespace {ns}, podSelector {sel} (from {ref}'s {scope['origin']}); no host "
        "processes, no other namespace"
    )
    annotations = {
        "generated-by": f"kube-noob {__version__} runtime enforcement policy generation",
        "input-digest": f"sha256:{digest}",
        "workload": ref,
        "template": t.name,
        "trigger": t.trigger,
        "scope": scope_text,
        "validate-scope": f"kubectl get pods -n {ns} -l {sel}",
        "action": t.action,
        "kills-process": t.kills,
        "prevents-operation": t.prevents,
        "prerequisites": "; ".join(_PREREQUISITES),
        "false-positive-risks": "; ".join(t.false_positives),
        "source": t.source,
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
            "podSelector": json.loads(json.dumps(scope["podSelector"])),
            "options": [dict(o) for o in _OPTIONS],
            "kprobes": json.loads(json.dumps(list(t.probes))),
        },
    }


def _schema() -> dict[str, Any]:
    from importlib import resources

    text = resources.files("kube_noob.containment").joinpath("tetragon_tracingpolicynamespaced.schema.json")
    loaded: dict[str, Any] = json.loads(text.read_text(encoding="utf-8"))
    return loaded


_DNS_SUBDOMAIN = re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*\Z")


def validate_policy(policy: dict[str, Any]) -> list[str]:
    """Every reason this policy is not one kube-noob may write: the vendored TracingPolicyNamespaced schema (pruned
    from Tetragon's CRD to the fields written here, unknown fields refused, since the API server would drop one
    without a word), and what the schema cannot say: the kind, a namespace, a non-empty podSelector, an explicit
    `syscall` on every hook, an Override Tetragon would accept, and the options it needs."""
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
        problems.append(f"metadata.name {name!r} is not a DNS subdomain name")
    if not _NAME.match(ns):
        problems.append("metadata.namespace is not a plain Kubernetes name")
    annotations = meta.get("annotations")
    if not isinstance(annotations, dict) or any(not isinstance(v, str) for v in annotations.values()):
        problems.append("metadata.annotations is not a map of strings")  # an empty map is caught as lacking below
    elif missing := sorted({ANNOTATION + k for k in _REQUIRED_ANNOTATIONS} - set(annotations)):
        problems.append(f"metadata.annotations lacks {', '.join(missing)}")
    if not (isinstance(spec.get("podSelector"), dict) and spec["podSelector"].get("matchLabels")):
        problems.append("spec.podSelector.matchLabels is empty: the policy would select every pod in the namespace")
    options = {(o.get("name"), o.get("value")) for o in spec.get("options") or [] if isinstance(o, dict)}
    if not {(o["name"], o["value"]) for o in _OPTIONS} <= options:
        problems.append("spec.options lacks disable-kprobe-multi or policy-mode")
    for i, probe in enumerate(spec.get("kprobes") or []):
        if not isinstance(probe, dict):
            continue
        if "syscall" not in probe:
            problems.append(f"spec.kprobes.{i}: syscall is not written, and the CRD defaults it to true")
        why = override_problem(probe)
        if why:
            problems.append(f"spec.kprobes.{i}: {why}")
    return problems


_REQUIRED_ANNOTATIONS = (
    "generated-by",
    "input-digest",
    "trigger",
    "scope",
    "action",
    "kills-process",
    "prevents-operation",
    "prerequisites",
    "false-positive-risks",
    "rollback",
)


def compile_enforcement(
    docs: list[Any], prof: profile.Profile, templates: tuple[str, ...], *, canary: str | None = None
) -> dict[str, Any]:
    """Runtime enforcement policies for the reviewed workloads: one TracingPolicyNamespaced per workload and template,
    for every workload the verdict did not find open. A workload already open gets none and is named (its cuts are the
    work, as for a tripwire). A workload whose scope cannot be established is named under ``refused`` with the reason;
    the command refuses the whole run then, so no file is written that leaves a reviewed workload out unseen."""
    for name in templates:
        why = template_problem(TEMPLATES[name])
        if why:
            raise ConfigError(f"runtime enforcement policy generation refused for {name}: {why}")
    digest = hashlib.sha256(json.dumps(docs, sort_keys=True, default=str).encode()).hexdigest()
    report = assess.assess_documents(docs, prof, input_digest=digest)
    verdicts = {w["workload"]: w["verdict"] for w in report["workloads"]}
    data = [d for d in docs if isinstance(d, dict)]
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
        if verdicts.get(ref) == "not-contained":
            not_generated.append(
                {"workload": ref, "reason": "already not contained: the ledger's cuts are the work, not enforcement"}
            )
            continue
        others = [(r, o) for r, o in named if r != ref and ref not in belongs[r]]
        scope, why = _scope(ref, site, others, verdicts.get(ref))
        if scope is None:
            refused.append({"workload": ref, "reason": why})
            continue
        for name in templates:
            policy = _policy(TEMPLATES[name], ref, scope, report["inputDigest"])
            problems = validate_policy(policy)
            if problems:
                raise KubeNoobError(f"a generated policy failed its own validation, refused: {problems[0]}")
            policies.append({"workload": ref, "template": name, "policy": policy})
    return {
        "schema": ENFORCE_SCHEMA,
        "engine": "tetragon",
        "inputDigest": report["inputDigest"],
        "verdict": report["verdict"],
        "templates": list(templates),
        "policies": policies,
        "notGenerated": not_generated,
        "refused": refused,
        "applied": False,
        "note": "written and never applied: kube-noob applies nothing and contacts no cluster",
        **({"canary": _canary(data, canary, report["inputDigest"])} if canary is not None else {}),
    }


ENFORCE_HEADER = (
    "# kube-noob runtime enforcement policy generation: Tetragon TracingPolicyNamespaced files.\n"
    "# NOTHING HERE HAS BEEN APPLIED. kube-noob never applies a policy and never contacts a cluster.\n"
    "# Each policy below can KILL a process (Sigkill) and make a kernel call fail (Override) in the pods it selects.\n"
    "# Promotion path, never automatic: monitor (`posture tripwires` without --enforce) -> review the matches\n"
    "# (`posture contain --sensor-events`) -> validate the scope (each policy's validate-scope annotation) ->\n"
    "# approve -> apply this file. To load a policy without its actions first, set its policy-mode option to\n"
    "# monitor: Tetragon then elides the enforcement and still reports the matches.\n"
    "# Roll back: delete the policy (each policy's rollback annotation is the command).\n"
)


def _comment(text: str) -> str:
    return "".join(f"# {line}\n" for line in text.splitlines())


def render_enforcement(doc: dict[str, Any]) -> str:
    """The policies as one YAML stream, header first, each policy after a comment that says what it does."""
    from kube_noob import __version__
    from kube_noob.yamlio import dump_yaml

    out = [ENFORCE_HEADER, f"# Generated by kube-noob {__version__} from input sha256:{doc['inputDigest']}.\n"]
    out += [f"# Not generated: {n['workload']}: {n['reason']}.\n" for n in doc["notGenerated"]]
    witness = doc.get("canary")
    if witness:
        out.append(
            f"# Canary {witness['nonce']}: run once on each node, then give Tetragon's export to `kube-noob posture "
            f"contain --sensor-events FILE --canary {witness['nonce']}`. It is a shell no-op: it loads no module and "
            "writes no file,\n# so no policy here matches it. Nothing exempts it by name or path, which a payload "
            "could copy.\n"
            + "".join(f"#   node {f['node']}: {f['command']}\n" for f in witness["fire"])
            + (
                ""
                if witness["fire"]
                else "#   (the input names no node for any pod: export the Pods with their status)\n"
            )
        )
    for p in doc["policies"]:
        meta = p["policy"]["metadata"]
        notes = {k.removeprefix(ANNOTATION): v for k, v in meta["annotations"].items()}
        out.append(
            "---\n"
            + _comment(
                f"Policy {meta['name']} in namespace {meta['namespace']}, for {p['workload']} ({p['template']}).\n"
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
            + dump_yaml(p["policy"], sort_keys=False, default_flow_style=False, width=4096)
        )
    return "".join(out)
