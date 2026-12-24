#!/usr/bin/env python3
"""Hold what `kube-noob posture images` says of running images to a real cluster (G633).

It starts a registry beside a kind cluster, moves a tag there from one image to another between two pods, asks for a
third by digest and loads a fourth onto the node by hand. The exported pods must say exactly that.

Usage: python scripts/images_kind_test.py --cluster kn   (needs docker, kind and kubectl)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

Obj = dict[str, Any]
REGISTRY, PORT, SPACE = "kn-registry", "5001", "kn-images"
BASE = "registry.k8s.io/pause:3.10"
SERVER = "mirror.gcr.io/library/registry:2"


def run(*words: str, stdin: str | None = None) -> str:
    tool = shutil.which(words[0]) or words[0]
    p = subprocess.run([tool, *words[1:]], capture_output=True, text=True, timeout=300, check=False, input=stdin)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(words)}: {p.stderr.strip()[-800:]}")
    return p.stdout


def build(tag: str, mark: str) -> None:
    run("docker", "build", "-q", "-t", tag, "--label", f"mark={mark}", "-", stdin=f"FROM {BASE}\n")


def push(mark: str) -> str:
    """Push another image under the same tag, and give the digest the registry has for it."""
    name = f"localhost:{PORT}/web"
    build(f"{name}:1", mark)
    run("docker", "push", "-q", f"{name}:1")
    held = json.loads(run("docker", "image", "inspect", f"{name}:1"))[0]["RepoDigests"]
    return next(str(d).partition("@")[2] for d in held if d.startswith(name))


def start(name: str, image: str, policy: str = "IfNotPresent") -> None:
    box = {"name": "c", "image": image, "imagePullPolicy": policy}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": SPACE},
           "spec": {"terminationGracePeriodSeconds": 0, "containers": [box]}}  # fmt: skip
    run("kubectl", "apply", "-f", "-", stdin=json.dumps(pod))
    run("kubectl", "-n", SPACE, "wait", f"pod/{name}", "--for=condition=Ready", "--timeout=120s")


def check(node: str, cluster: str) -> list[str]:
    run("docker", "run", "-d", "--name", REGISTRY, "--network", "kind", "-p", f"127.0.0.1:{PORT}:5000", SERVER)
    where = f"/etc/containerd/certs.d/{REGISTRY}:5000"
    run("docker", "exec", node, "mkdir", "-p", where)
    run("docker", "exec", "-i", node, "cp", "/dev/stdin", f"{where}/hosts.toml",
        stdin=f'[host."http://{REGISTRY}:5000"]\n')  # fmt: skip
    time.sleep(3)
    run("kubectl", "create", "namespace", SPACE)
    image = f"{REGISTRY}:5000/web"
    first = push("one")
    start("before", f"{image}:1", "Always")
    second = push("two")
    start("after", f"{image}:1", "Always")
    start("pinned", f"{image}@{second}")
    build("kube-noob.test/by-hand:dev", "three")
    run("kind", "load", "docker-image", "kube-noob.test/by-hand:dev", "--name", cluster)
    start("by-hand", "kube-noob.test/by-hand:dev")
    loaded = "kube-noob.test/by-hand:dev"
    # The kubelet writes down what images its node has every few minutes.
    end = time.monotonic() + 420
    while time.monotonic() < end:
        names = json.dumps(json.loads(run("kubectl", "get", "node", node, "-o", "json"))["status"].get("images"))
        if loaded in names and f"{image}@{first}" in names and f"{image}@{second}" in names:
            break
        time.sleep(5)
    else:
        return [f"the node never listed the images: {names}"]
    with tempfile.TemporaryDirectory() as tmp:
        export = Path(tmp) / "export.yaml"
        parts = [run("kubectl", "-n", SPACE, "get", "pods", "-o", "yaml"), run("kubectl", "get", "nodes", "-o", "yaml")]
        export.write_text("---\n".join(parts), encoding="utf-8")
        words = [shutil.which("kube-noob") or "kube-noob", "posture", "images", "-f", str(export), "--format", "json"]
        told = subprocess.run(words, capture_output=True, text=True, timeout=120, check=False)
    print(told.stdout, told.stderr)
    r: Obj = json.loads(told.stdout)
    problems = []
    got = {str(f["acceptAs"]).partition("#")[0]: f for f in r["findings"]}
    if set(got) != {f"tag:{image}:1", f"not-pulled:{loaded}"}:
        problems.append(f"the findings are {sorted(got)}")
    moved = got.get(f"tag:{image}:1", {})
    if not all(d in str(moved.get("detail")) for d in (first, second)):
        problems.append(f"the tag was {first} and then {second}, and it says {moved.get('detail')}")
    if moved.get("containers") != [f"{SPACE}/after[c]", f"{SPACE}/before[c]"]:
        problems.append(f"the tag is asked for by {moved.get('containers')}")
    if (told.returncode, r["byDigest"], r["notDetermined"]) != (1, 1, []):
        problems.append(f"exit {told.returncode}, {r['byDigest']} by digest, not determined: {r['notDetermined']}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--cluster", required=True, help="the name of the kind cluster")
    a = parser.parse_args()
    node = f"{a.cluster}-control-plane"
    try:
        problems = check(node, a.cluster)
    except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError, StopIteration) as exc:
        problems = [f"it did not run: {exc!r}"]
    for p in problems:
        print(f"::error title=posture images::{p}")
    print(f"::notice title=posture images::{'as it was made' if not problems else f'{len(problems)} wrong'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
