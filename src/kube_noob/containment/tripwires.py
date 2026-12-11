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
- No rule blocks, kills or acts; every rule warns.
- A name from the input is written into a condition only when it is a plain Kubernetes name; anything else is named
  as not compiled, so no input can change what a rule matches.
- The same input gives the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.containment import assess, network, profile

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
