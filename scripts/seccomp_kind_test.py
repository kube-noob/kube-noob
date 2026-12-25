#!/usr/bin/env python3
"""Hold `kube-noob posture seccomp` to a real node (G643).

It puts profiles on a kind node, starts a pod with each, and asks the kernel for every call the command judges. A call
the filter refuses comes back with an error no such call has of its own, so what was refused is known and not guessed.
Docker's own profile is among them, as the file it is.

Usage: python scripts/seccomp_kind_test.py --cluster kn   (needs docker, kind and kubectl)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

from kube_noob import seccomp
from kube_noob.containment import syscalls

Obj = dict[str, Any]
SPACE, IMAGE = "kn-seccomp", "kn-asks:1"
DOCKERS = "https://raw.githubusercontent.com/moby/moby/v28.0.0/profiles/seccomp/default.json"
REFUSED = 123  # ENOMEDIUM: there is no medium in any drive
ALLOW, ERRNO = "SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"
NAMESPACES = 0x7E020000

OLD = 1_000_000  # added to the number of a call that is made as a 32-bit program makes it
#: Calls only a 32-bit program has: their numbers there
ONLY32 = {"umount": 22, "stime": 25, "clock_settime64": 404, "vm86": 166, "vm86old": 113, "socketcall": 102}

#: Asks for each "label nr arg arg arg" of its input in a process of its own, and prints the error or 0, or -1 for one
#: that did not live to tell.
ASKS = r"""
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char line[256];
  FILE *f = fopen("/proc/self/status", "r");
  while (f && fgets(line, sizeof line, f)) if (!strncmp(line, "Seccomp:", 8)) printf("mode %d\n", atoi(line + 8));
  fflush(stdout);
  for (int i = 1; i + 4 < argc; i += 5) {
    int p[2], e = -1;
    if (pipe(p)) return 1;
    pid_t child = fork();
    if (!child) {
      close(p[0]);
      alarm(5);
      long nr = atol(argv[i + 1]), r;
      unsigned long a = strtoul(argv[i + 2], 0, 0), b = strtoul(argv[i + 3], 0, 0), c = strtoul(argv[i + 4], 0, 0);
      if (nr >= 1000000) {
        __asm__ volatile("int $0x80" : "=a"(r) : "0"(nr - 1000000), "b"(a), "c"(b), "d"(c), "S"(0), "D"(0)
                         : "memory", "r8", "r9", "r10", "r11");
        if ((int)r < 0 && (int)r > -4096) { errno = -(int)r; r = -1; } else r = 0;
      } else r = syscall(nr, a, b, c, 0, 0, 0);
      e = r < 0 ? errno : 0;
      if (write(p[1], &e, sizeof e) < 0) _exit(1);
      _exit(0);
    }
    close(p[1]);
    if (read(p[0], &e, sizeof e) != sizeof e) e = -1;
    close(p[0]);
    waitpid(child, 0, 0);
    printf("%s %d\n", argv[i], e);
    fflush(stdout);
  }
  puts("done");
  return 0;
}
"""


def run(*words: str, stdin: str | None = None, cwd: Path | None = None) -> str:
    tool = shutil.which(words[0]) or words[0]
    p = subprocess.run([tool, *words[1:]], capture_output=True, text=True, timeout=300, check=False, input=stdin,
                       cwd=cwd)  # fmt: skip
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(words)[:200]}: {p.stderr.strip()[-800:]}")
    return p.stdout


def fetch(address: str) -> bytes:
    """A file from a fixed https address. The server says 503 now and then."""
    for wait in (5, 15, 45, 0):
        try:
            with urllib.request.urlopen(address, timeout=60) as r:
                held: bytes = r.read()
                return held
        except OSError:
            if not wait:
                raise
            time.sleep(wait)
    raise AssertionError("not reached")


def rule(names: str, action: str = ALLOW, *args: tuple[str, int, int]) -> Obj:
    held = [{"index": 0, "op": f"SCMP_CMP_{op}", "value": v, "valueTwo": two} for op, v, two in args]
    return {"names": names.split(), "action": action, "args": held}


def profiles() -> dict[str, Obj]:
    dockers = json.loads(fetch(DOCKERS))
    every = " ".join(sorted(syscalls.names("x64") - {"socket", "clone", "clone3", "mount", "bpf"}))
    clone = rule("clone", ALLOW, ("MASKED_EQ", NAMESPACES, 0))
    out = {
        "dockers": dockers,
        "misspelled": {"defaultAction": ALLOW, "syscalls": [rule("mount unsahre bpf", ERRNO)]},
        "order": {"defaultAction": ERRNO, "syscalls": [rule(every), clone, rule("clone"), rule("socket")]},
        "ranges": {"defaultAction": ERRNO, "syscalls": [rule(every), clone,
                   *(rule("socket", ALLOW, (op, v, 0)) for op, v in (("LT", 38), ("EQ", 39), ("GT", 40)))]},
        "families": {"defaultAction": ERRNO, "syscalls": [rule(every), clone,
                     *(rule("socket", ALLOW, ("EQ", v, 0)) for v in (1, 2, 10, 16))]},
        # What a recorder writes: the numbers one program used. The first is its fork.
        "recorded": {"defaultAction": ERRNO, "syscalls": [rule(every),
                     *(rule("clone", ALLOW, ("EQ", v, 0)) for v in (0x01200011, 0x10020011)),
                     {**rule("socket", ALLOW, ("EQ", 2, 0)), "args": [{"index": 1, "op": "SCMP_CMP_EQ", "value": 2}]}]},
        # A 32-bit program's calls: the same names with the architecture listed and without it
        "old": {"defaultAction": ERRNO, "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86"],
                "syscalls": [rule(f"{every} umount stime clock_settime64"), clone,
                             rule("socket", ALLOW, ("EQ", 2, 0))]},
        "closed": {"defaultAction": ERRNO, "syscalls": [rule(f"{every} umount stime clock_settime64"), clone]},
        # A NUL ends a name, and a rule that is the default in other words is left out
        "names": {"defaultAction": "SCMP_ACT_KILL", "syscalls": [rule(every), clone,
                  rule("mount umount2", "SCMP_ACT_KILL_THREAD"), rule("mount umount2 setns\0x")]},
        "empty": {},
        "wrong": {"defaultAction": "SCMP_ACT_DENY", "syscalls": []},
    }  # fmt: skip
    for p in out.values():  # what is refused is refused with one error, so that it can be told apart
        for r in [p, *p.get("syscalls", [])]:
            if r.get("defaultAction", r.get("action")) == ERRNO:
                r["defaultErrnoRet" if "defaultAction" in r else "errnoRet"] = REFUSED
    return out


#: More ways to ask for what the module asks for: the first two arguments
WAYS = {
    "clone (user namespace)": [(0x10000011, 0), (0x10000000, 0), (0x10020011, 0)],
    "socket (AF_ALG)": [(38, 5), (38, 0x80005)],
    "socket (AF_VSOCK)": [(40, 1), (40, 0x80001), (40, 2)],
    "personality (no address randomisation)": [(0x40000, 0), (0x40008, 0)],
}


def questions() -> dict[str, tuple[str, int, tuple[int, ...]]]:
    """label -> (what the module calls it, the number, the arguments). "+" marks a bit the kernel does not look at."""
    numbers = {name: nr for nr, name in syscalls.table()["x64"].items()}
    out: dict[str, tuple[str, int, tuple[int, ...]]] = {}
    out["socketcall@32"] = ("socketcall", ONLY32["socketcall"] + OLD, (1, 2**32 - 1, 0))  # 1 asks for a socket
    for c in [c for g in seccomp._GROUPS for c in g.calls]:
        if c in ONLY32:
            out[f"{c}@32"] = (c, ONLY32[c] + OLD, (2**32 - 1,) * 3)
        elif c in numbers:  # numbers no call takes: it is asked for and does nothing
            out[c] = (c, numbers[c], (2**64 - 1,) * 3)
        for first, second in WAYS.get(c, []):
            name = seccomp._ASKED[c][0]
            out[f"{name}.{first:x}.{second:x}"] = (c, numbers[name], (first, second))
            if name != "clone":  # clone would be the same with it
                out[f"{name}.{first:x}.{second:x}+"] = (c, numbers[name], (first | 2**32, second))
    return out


def words(asked: dict[str, tuple[str, int, tuple[int, ...]]]) -> list[str]:
    return [w for k, (_, nr, args) in asked.items() for w in (k, str(nr), *(str(a) for a in (*args, 0, 0, 0)[:3]))]


def answers(printed: str) -> dict[str, int]:
    return {k: int(v) for k, _, v in (line.partition(" ") for line in printed.split("\n")) if v}


def held(name: str, profile: Obj, got: dict[str, int]) -> list[str]:
    """Where the command and the kernel differ on one profile."""
    lets = seccomp._judge(profile, seccomp.CONTAINERD)
    if lets.off:
        return [] if got["mode"] == 0 else [f"{name}: said to be no filter, and the mode is {got['mode']}"]
    out = [] if got["mode"] == 2 else [f"{name}: the pod runs without a filter"]
    read = seccomp._read(profile, seccomp.CONTAINERD, "amd64")
    if read is None:
        return [*out, f"{name}: read as no filter"]
    through: dict[str, set[bool]] = {}
    for label, (call, _, args) in questions().items():
        passed = got[label] not in (REFUSED, -1)
        through.setdefault(call + "+" * label.endswith("+"), set()).add(passed)
        if not label.endswith("@32") and (read.verdict(label.partition(".")[0], args) == "allow") != passed:
            out.append(f"{name}: {label} got {got[label]}, and the module reads the rules otherwise")
    for call in {c.rstrip("+") for c in through}:
        said, plain, above = lets.calls.get(call, ""), through[call], through.get(call + "+", {False})
        right = {"yes": True in plain, "above": plain == {False} and True in above}.get(said, plain | above == {False})
        if not right:
            out.append(f"{name}: {call} is said to be {said or 'refused'}: {sorted(plain)}, with a bit above {above}")
    return out


def pod(name: str) -> str:
    """Start a pod with the profile, and give what it printed or why it does not start."""
    rules = {"type": "Localhost", "localhostProfile": f"kn/{name}.json"}
    context = {"runAsUser": 65532, "allowPrivilegeEscalation": False, "seccompProfile": rules}
    box: Obj = {"name": "c", "image": IMAGE, "imagePullPolicy": "Never", "args": words(questions())}
    box["securityContext"] = context
    spec = {"restartPolicy": "Never", "terminationGracePeriodSeconds": 0, "containers": [box]}
    meta = {"name": name, "namespace": SPACE}
    run("kubectl", "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "Pod", "metadata": meta,
        "spec": spec}))  # fmt: skip
    for _ in range(90):
        status = json.loads(run("kubectl", "-n", SPACE, "get", "pod", name, "-o", "json"))["status"]
        state = (status.get("containerStatuses") or [{}])[0].get("state", {})
        why = str(state.get("waiting", {}).get("reason"))
        if why in ("CreateContainerError", "RunContainerError"):
            return why
        if state.get("terminated", {}).get("reason") == "StartError":
            return "StartError"
        if "terminated" in state:
            return run("kubectl", "-n", SPACE, "logs", name)
        time.sleep(1)
    raise RuntimeError(f"pod {name} neither ran nor failed: {status}")


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--cluster", required=True)
    cluster = parser.parse_args().cluster
    node = f"{cluster}-control-plane"
    home = Path(tempfile.mkdtemp(prefix="seccomp-kind-"))
    (home / "asks.c").write_text(ASKS, encoding="utf-8")
    run("gcc", "-O1", "-static", "-Wall", "-Werror", "-o", "asks", "asks.c", cwd=home)
    (home / "Dockerfile").write_text('FROM scratch\nCOPY asks /asks\nENTRYPOINT ["/asks"]\n', encoding="utf-8")
    run("docker", "build", "-q", "-t", IMAGE, str(home))
    run("kind", "load", "docker-image", IMAGE, "--name", cluster)
    run("docker", "exec", node, "mkdir", "-p", "/var/lib/kubelet/seccomp/kn")
    run("kubectl", "create", "namespace", SPACE)
    for _ in range(60):  # its default account follows the namespace
        if "default" in run("kubectl", "-n", SPACE, "get", "serviceaccounts", "-o", "name"):
            break
        time.sleep(1)
    problems, compared = [], 0
    for name, profile in profiles().items():
        where = f"/var/lib/kubelet/seccomp/kn/{name}.json"
        run("docker", "exec", "-i", node, "sh", "-c", f"cat > {where}", stdin=json.dumps(profile))
        said = pod(name)
        if name == "wrong":
            if seccomp._judge(profile, seccomp.CONTAINERD).refused == "" or not said.endswith("Error"):
                problems.append(f"{name}: said to be refused, and the pod gave {said[:200]}")
            continue
        got = answers(said)
        missing = sorted(set(questions()) - set(got))
        if "done" not in said or missing:
            problems.append(f"{name}: the pod did not answer for {missing[:5]}: {said[-300:]}")
            continue
        differ = held(name, profile, got)
        compared += len(questions())
        problems += differ
        through = sum(1 for k in questions() if got[k] != REFUSED)
        print(f"{'FAIL' if differ else 'ok  '} {name}: {through} of {len(questions())} let through")
    for p in problems:
        print(f"::error title=posture seccomp::{p}")
    print(f"{compared} answers compared, {len(problems)} differ")
    return 1 if problems or not compared else 0


if __name__ == "__main__":
    sys.exit(main())
