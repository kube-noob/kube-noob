"""What `kube-noob posture nodes` says of a kubelet, against that kubelet (G618).

Usage (in CI, on a kind cluster): python scripts/nodes_kind_test.py

It saves the Nodes and one kubelet's `/configz` as the documentation tells a user to, and reads them. Then it asks the
kubelet itself, from inside the node and without a sign-in: may anybody list its pods on port 10250, and does the
read-only port answer. It does so three times: as kind made the node, with the kubelet opened to everybody, and with
the settings put back. What the report says must be what the kubelet did, each time. The versions the report read must
be the ones the node's own programs print.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import time
from typing import Any

from kube_noob import nodes
from kube_noob.yamlio import documents_from_objects, load_documents

KUBECTL = shutil.which("kubectl") or "kubectl"
DOCKER = shutil.which("docker") or "docker"
CONFIG = "/var/lib/kubelet/config.yaml"
PORT = 10255


def run(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=120, check=False)
    if check and done.returncode:
        raise SystemExit(f"::error title=posture nodes setup::{' '.join(args)[:200]}: {done.stderr[:800]}")
    return done.stdout


def on(node: str, *args: str, check: bool = True, stdin: str | None = None) -> str:
    return run(DOCKER, "exec", *(["-i"] if stdin is not None else []), node, *args, check=check, stdin=stdin)


def status(node: str, url: str) -> str:
    """The HTTP status an unauthenticated request gets from inside the node; 000 when nothing answers."""
    said = on(node, "curl", "-sk", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", url, check=False)
    return said.strip()[-3:]


def saved(node: str) -> str:
    """The kubelet's settings, asked for until it answers: it was restarted just before."""
    for _ in range(60):
        out = run(KUBECTL, "get", "--raw", f"/api/v1/nodes/{node}/proxy/configz", check=False)
        if out.strip():
            return out
        time.sleep(2)
    raise SystemExit("::error title=posture nodes setup::the kubelet never answered /configz")


def restart(node: str, config: str) -> None:
    on(node, "sh", "-c", f"cat > {CONFIG}", stdin=config)
    on(node, "systemctl", "restart", "kubelet")
    for _ in range(60):
        if status(node, "https://127.0.0.1:10250/healthz") != "000":
            return
        time.sleep(2)
    raise SystemExit("::error title=posture nodes setup::the kubelet did not come back")


def main() -> int:
    held = run(KUBECTL, "get", "nodes", "-o", "yaml")
    names = run(KUBECTL, "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}").split()
    node = names[0]
    original = on(node, "cat", CONFIG)
    before = load_documents(original)[0].data
    opened = json.loads(json.dumps(before))
    opened["authentication"]["anonymous"]["enabled"] = True
    opened["authorization"]["mode"] = "AlwaysAllow"
    opened["readOnlyPort"] = PORT
    failures = 0

    def expect(title: str, ok: bool, detail: str) -> None:
        nonlocal failures
        failures += not ok
        print(f"::{'notice' if ok else 'error'} title=posture nodes {title}::{'ok' if ok else 'FAIL'} {detail}")

    def look(title: str) -> set[str]:
        raw = saved(node)
        report = nodes.report([("nodes.yaml", load_documents(held))], [(node, load_documents(raw))])
        found = {f["id"] for f in report["findings"] if f["id"].startswith("kubelet-")}
        pods = status(node, "https://127.0.0.1:10250/pods")
        plain = status(node, f"http://127.0.0.1:{PORT}/pods")
        said_open, said_port = "kubelet-open" in found, "kubelet-read-only-port" in found
        got = json.loads(raw)["kubeletconfig"]
        keys = {k: got.get(k, "absent") for k in ("readOnlyPort", "seccompDefault", "podPidsLimit")}
        expect(
            title,
            said_open == (pods == "200") and said_port == (plain == "200"),
            f"said {sorted(found) or 'nothing'}; without a sign-in port 10250 answered {pods} and {PORT} {plain}; "
            f"configz {keys} anonymous={got['authentication']['anonymous']} mode={got['authorization'].get('mode')}",
        )
        unsettled = [x["what"] for x in report["notDetermined"] if "kubelet settings" in x["what"]]
        expect(f"{title}, settings read in full", not unsettled, f"not determined: {unsettled}")
        return found

    try:
        expect("as kind made it is closed", not look("as kind made it"), "")
        restart(node, json.dumps(opened))
        expect("opened is found", {"kubelet-open", "kubelet-read-only-port"} <= look("opened on purpose"), "")
    finally:
        restart(node, original)
    expect("closed again", not look("put back"), "")

    out = nodes._Report()
    first = next(n for n in nodes.read_nodes([("n", load_documents(held))], out) if n.name == node)
    kubelet = re.search(r"v\d+\.\d+\.\d+\S*", on(node, "kubelet", "--version"))
    runtime = re.search(r"\bv?(\d+\.\d+\.\d+)", on(node, "containerd", "--version"))
    read: Any = (first.kubelet and first.kubelet.shown, first.runtime_version and first.runtime_version.key[:3])
    real = (kubelet and kubelet[0], runtime and tuple(int(x) for x in runtime[1].split(".")))
    expect("versions are the node's own", read == real, f"read {read}; the node says {real}")
    whole = nodes.report([("nodes.yaml", documents_from_objects([d.data for d in load_documents(held)]))])
    print(f"::notice title=posture nodes on this cluster::{nodes.text(whole)[:900]}".replace("\n", "%0A"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
