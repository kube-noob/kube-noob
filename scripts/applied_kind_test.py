#!/usr/bin/env python3
"""Hold `kube-noob posture applied` to a real node (G634).

It makes pods that ask for different things, and changes three of them on the node, behind Kubernetes' back: a root
filesystem is made writable, a memory limit is taken off, and a shell is put into a container from outside. It also
starts a container with the node's own containerd, which no pod has. Then it collects with the script a user would run,
once on the node and once from a debug pod, and the report must name those and the pods whose manifests ask for what the
runtime does not give, and no other.

What the kernel says of a process is asked a second way as well: from inside the container, with `kubectl exec`. The
two must agree, or the script reads the wrong process.

Usage: python scripts/applied_kind_test.py --out applied.json   (needs kubectl, docker and a disposable kind cluster)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

from kube_noob import applied

Obj = dict[str, Any]

DOCKER = shutil.which("docker") or "docker"
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.47"
#: the container without a pod, which is made after the first look
ALONE = "kn-applied-no-pod"
#: name, and the checks the report must name for it: these and no others.
CASES: list[tuple[str, set[str]]] = [
    ("applied-strict", set()),
    ("applied-defaults", set()),
    ("applied-host", set()),
    ("applied-probes", set()),
    ("applied-privileged", {"seccomp", "capabilities"}),
    ("applied-idle-capability", {"capabilities-idle"}),
    ("applied-image-groups", {"groups"}),
    ("applied-root-remounted", {"read-only-root"}),
    ("applied-limit-taken-off", {"memory-limit"}),
    ("applied-stranger", {"stranger"}),
]
STRICT: Obj = {
    "runAsUser": 2000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
    "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"},
}  # fmt: skip
NS = "kn-applied"


def pod(name: str) -> Obj:
    context, wide, probe = STRICT, {}, {}
    if name in {"applied-defaults", "applied-host"}:
        context = {}
    elif name == "applied-privileged":
        context = {"privileged": True, "seccompProfile": STRICT["seccompProfile"], "capabilities": {"drop": ["ALL"]}}
    elif name == "applied-idle-capability":
        context = {**STRICT, "capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]}}
    elif name == "applied-image-groups":
        # agnhost has a user 1000 whom its /etc/group puts into group 50000 (KEP-3619).
        context, wide = {**STRICT, "runAsUser": 1000, "runAsGroup": 3000}, {"supplementalGroups": [4000]}
    elif name == "applied-probes":
        probe = {"livenessProbe": {"exec": {"command": ["true"]}, "periodSeconds": 1}}
    box = {"name": "app", "image": IMAGE, "command": ["sleep", "3600"], "securityContext": context,
           "resources": {"limits": {"memory": "50000001"}}, **probe}  # fmt: skip
    spec: Obj = {"terminationGracePeriodSeconds": 0, "containers": [box], "securityContext": wide}
    if name == "applied-host":
        spec |= {"hostNetwork": True, "hostPID": True, "hostIPC": True}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS}, "spec": spec}


def on(node: str, *args: str, stdin: str | None = None) -> str:
    done = subprocess.run([DOCKER, "exec", *(["-i"] if stdin is not None else []), node, *args], input=stdin,
                          capture_output=True, text=True, timeout=180, check=False)  # fmt: skip
    if done.returncode:
        raise RuntimeError(f"on {node}: {' '.join(args)[:120]}: {done.stderr[:300]}")
    return done.stdout


def first_process(text: str, ident: str) -> applied.Process:
    """The container's first process, as the script saw it."""
    held = [p for p in applied.read("node", text).processes if ident in p.path]
    return min(held, key=lambda p: (p.inner != 1, p.started))


def tamper(node: str, text: str, ids: dict[str, str]) -> dict[str, str]:
    """Four things done behind Kubernetes' back. What could not be done is returned, and does not hide the others."""
    pid = {n: str(first_process(text, ident).pid) for n, ident in ids.items()}

    def group(name: str) -> str:
        return on(node, "find", "/sys/fs/cgroup", "-type", "d", "-name", f"*{ids[name]}*").split()[0]

    def root() -> None:
        # With a device named, the image's own mount does not look the root up in a list whose line may be too long.
        on(node, "nsenter", "-t", pid["applied-root-remounted"], "-m", "-p", "mount", "-o", "remount,rw,bind", "none",
           "/")  # fmt: skip

    def limit() -> None:
        on(node, "sh", "-c", 'echo max > "$1/memory.max"', "sh", group("applied-limit-taken-off"))

    def alone() -> None:
        # A container of the node's own containerd that no pod has: the cluster does not know of it.
        on(node, "ctr", "-n", "k8s.io", "run", "-d", "--null-io", IMAGE, ALONE, "sleep", "3600")

    def stranger() -> None:
        enter = 'echo $$ > "$1/cgroup.procs"; exec nsenter -t "$2" -m -p -n sleep 3600'
        subprocess.run([DOCKER, "exec", "-d", node, "sh", "-c", enter, "sh", group("applied-stranger"),
                        pid["applied-stranger"]], check=True, timeout=60)  # fmt: skip

    failed = {}
    for name, step in (("applied-root-remounted", root), ("applied-limit-taken-off", limit),
                       ("applied-no-pod", alone), ("applied-stranger", stranger)):  # fmt: skip
        try:
            step()
        except (RuntimeError, subprocess.SubprocessError, LookupError) as exc:
            failed[name] = f"it could not be changed: {exc}"
    return failed


def inside(name: str) -> dict[str, str]:
    """What the kernel says of the container's first process to somebody in the container."""
    who = "self" if name == "applied-host" else "1"  # there number 1 is the node's own first process
    said = kind.kubectl("-n", NS, "exec", name, "--", "cat", f"/proc/{who}/status")
    rows = dict(line.split(":", 1) for line in said.splitlines() if ":" in line)
    keys = ("Uid", "CapBnd", "CapEff", "NoNewPrivs", "Seccomp")
    return {k: " ".join(rows[k].split()) for k in keys}


def seen(p: applied.Process) -> dict[str, str]:
    return {"Uid": " ".join(map(str, p.uid)), "CapBnd": f"{p.caps['Bnd']:016x}", "CapEff": f"{p.caps['Eff']:016x}",
            "NoNewPrivs": str(p.no_new_privs), "Seccomp": str(p.seccomp)}  # fmt: skip


def judged(text: str, pods: str, folder: Path) -> tuple[int, Obj]:
    """The command as a user runs it. A probe that starts in that moment means another run, which the caller makes."""
    (folder / "node.txt").write_text(text, encoding="utf-8")
    (folder / "pods.json").write_text(pods, encoding="utf-8")
    code, said = kind.noob("posture", "applied", str(folder / "node.txt"), "-f", str(folder / "pods.json"))
    return code, said


def checks(said: Obj) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {n: set() for n, _ in CASES}
    for f in said["findings"]:
        ns, owner, _ = f["container"].split("/")
        if ns == NS:
            out[owner].add(f["check"])
    return out


def from_a_debug_pod(node: str, script: str) -> str:
    """The other way the documentation gives: no shell on the node, and a pod that may see it."""
    args = [kind.KUBECTL, "debug", f"node/{node}", "--profile=sysadmin", f"--image={IMAGE}", "--",
            "chroot", "/host", "sh", "-c", script]  # fmt: skip
    done = subprocess.run(args, capture_output=True, text=True, timeout=180, check=False)
    name = re.search(r"node-debugger-\S+", done.stdout + done.stderr)
    if done.returncode or name is None:
        raise RuntimeError(f"kubectl debug: {(done.stderr or done.stdout)[:300]}")
    kind.kubectl("wait", "--for=jsonpath={.status.phase}=Succeeded", f"pod/{name.group()}", "--timeout=120s")
    return kind.kubectl("logs", name.group())


def run() -> dict[str, list[str]]:
    problems: dict[str, list[str]] = {n: [] for n, _ in CASES} | {"applied-no-pod": []}
    kind.kubectl("create", "namespace", NS)
    kind.apply([pod(n) for n, _ in CASES])
    kind.kubectl("-n", NS, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=240s")
    held = kind.items("pods", NS)
    ids = {p["metadata"]["name"]: p["status"]["containerStatuses"][0]["containerID"].split("//")[1] for p in held}
    node = held[0]["spec"]["nodeName"]
    script = applied.script()
    clean = on(node, "sh", "-s", stdin=script)
    for n, ident in ids.items():
        a, b = inside(n), seen(first_process(clean, ident))
        if a != b:
            problems[n].append(f"from inside the kernel says {a}, and the script read {b}")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for changed in (False, True):
            if changed:
                for n, why in tamper(node, clean, ids).items():
                    problems[n].append(why)
                time.sleep(2)
            for way in ("the node", "a debug pod"):
                for _ in range(8):
                    text = on(node, "sh", "-s", stdin=script) if way == "the node" else from_a_debug_pod(node, script)
                    now = {"apiVersion": "v1", "kind": "List", "items": kind.items("pods", NS)}
                    code, said = judged(text, json.dumps(now), folder)
                    if not said["notDetermined"]:
                        break
                    time.sleep(1.3)
                found = checks(said)
                touched = {"applied-root-remounted", "applied-limit-taken-off", "applied-stranger"}
                for n, wanted in CASES:
                    want = set() if n in touched and not changed else wanted
                    if found[n] != want:
                        when = "after" if changed else "before"
                        got = f"{sorted(found[n])}, expected {sorted(want)}"
                        problems[n].append(f"from {way}, {when} the changes: {got}")
                outside = [f["container"] for f in said["findings"] if f["check"] == "no-pod"]
                if [x.rsplit("/")[-1] for x in outside] != ([ALONE] if changed else []):
                    when = "after" if changed else "before"
                    problems["applied-no-pod"].append(f"from {way}, {when} the changes: {outside}")
                if said["notDetermined"] or code != 1:
                    left = said["notDetermined"][:3]
                    problems["applied-strict"].append(f"from {way}: exit {code}, not determined {left}")
        print(applied.text(said))
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    try:
        record = run()
    except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
        record = {n: [f"the case did not run: {exc}"] for n in [*(n for n, _ in CASES), "applied-no-pod"]}
    finally:
        kind.kubectl("delete", "namespace", NS, "--wait=false", check=False)
        for p in kind.items("pods", "default"):
            if re.match(r"node-debugger-", p["metadata"]["name"]):
                kind.kubectl("delete", "pod", p["metadata"]["name"], "--wait=false", check=False)
    for n, problems in record.items():
        print(f"{'FAIL' if problems else 'ok  '} {n}: {'; '.join(problems) or 'as predicted'}", flush=True)
        for wrong in problems:
            print(f"::error title=applied {n} on {version}::{wrong}")
    a.out.write_text(json.dumps({"kubernetes": version, "cases": record}, indent=1) + "\n", encoding="utf-8")
    right = sum(not p for p in record.values())
    print(f"::notice title=posture applied on {version}::{right} of {len(record)} containers were read right")
    return 0 if right == len(record) else 1


if __name__ == "__main__":
    sys.exit(main())
