"""What `kube-noob posture nodes` says of a kubelet, against that kubelet (G618).

Usage (in CI, on a kind cluster): python scripts/nodes_kind_test.py

It saves the Nodes and one kubelet's `/configz` as the documentation tells a user to, and reads them. Then it asks the
kubelet itself, from inside the node and without a sign-in: may anybody list its pods on port 10250, and does the
read-only port answer. It asks again as an account with no rights. It does so as kind made the node, with the kubelet
opened to everybody, with each half of that on its own, and with the settings put back. What the report says must be
what the kubelet did, each time. The versions the report read must
be the ones the node's own programs print.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import time
from datetime import date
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


def status(node: str, url: str, token: str = "") -> str:
    """The HTTP status a request gets from inside the node; 000 when nothing answers. A token goes in on stdin."""
    args = ["curl", "-sk", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "-K", "-", url]
    config = f'header = "Authorization: Bearer {token}"' if token else ""
    return on(node, *args, check=False, stdin=config).strip()[-3:]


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


SERVICE = """
apiVersion: v1
kind: Service
metadata: {name: reached, namespace: kube-system}
spec:
  type: NodePort
  selector: {k8s-app: kube-dns}
  ports: [{port: 9153, targetPort: 9153, protocol: TCP}]
"""


def order(node: str, held: str, expect: Any) -> None:
    """A pod is reachable from outside exactly when the order says so (G639). No node of a new cluster has anything
    against it, so the report is made for a day long after every date in the lists."""

    def ranked() -> dict[str, Any]:
        seen = run(KUBECTL, "get", "pods,services", "-A", "-o", "yaml")
        files = [("nodes.yaml", load_documents(held)), ("pods.yaml", load_documents(seen))]
        rows = nodes.report(files, today=date(2045, 1, 1))["patchFirst"]
        return {r["node"]: r for r in rows}

    def answers(port: str) -> str:
        ip = "{.status.addresses[?(@.type=='InternalIP')].address}"
        address = run(KUBECTL, "get", "node", node, "-o", f"jsonpath={ip}").split()[0]
        for _ in range(30):
            if (got := status(node, f"http://{address}:{port}/metrics")) != "000":
                return got
            time.sleep(1)
        return "000"

    before = {p for r in ranked().values() for p in r["reachedPods"]}
    run(KUBECTL, "apply", "-f", "-", stdin=SERVICE)
    port = run(KUBECTL, "-n", "kube-system", "get", "service", "reached", "-o", "jsonpath={.spec.ports[0].nodePort}")
    got, after = answers(port), ranked()
    run(KUBECTL, "-n", "kube-system", "delete", "service", "reached")
    new = {p for r in after.values() for p in r["reachedPods"]} - before
    wanted = bool(new) and all(p.startswith("kube-system/coredns-") for p in new)
    expect("the order sees a pod that can be reached", got == "200" and wanted, f"answered {got}; new: {sorted(new)}")


def main() -> int:
    held = run(KUBECTL, "get", "nodes", "-o", "yaml")
    names = run(KUBECTL, "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}").split()
    node = names[0]
    original = on(node, "cat", CONFIG)
    before = load_documents(original)[0].data

    def changed(anonymous: bool, mode: str, port: int) -> str:
        held = json.loads(json.dumps(before))
        held["authentication"]["anonymous"]["enabled"] = anonymous
        held["authorization"]["mode"] = mode
        held["readOnlyPort"] = port
        return json.dumps(held)

    # `default` in `default` has no rights on a kind cluster.
    token = run(KUBECTL, "-n", "default", "create", "token", "default", "--duration", "1h").strip()
    print(f"::add-mask::{token}")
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
        signed = status(node, "https://127.0.0.1:10250/pods", token)
        plain = status(node, f"http://127.0.0.1:{PORT}/pods")
        # 401: who are you. 403: I took you for system:anonymous, and that may not. 200: here you are.
        want = {"kubelet-read-only-port"} if plain == "200" else set()
        if pods == "200":
            want.add("kubelet-open")
        elif signed == "200":
            want.add("kubelet-allows-everyone-signed-in")
        elif pods == "403":
            want.add("kubelet-anonymous")
        got = json.loads(raw)["kubeletconfig"]
        keys = {k: got.get(k, "absent") for k in ("readOnlyPort", "seccompDefault", "podPidsLimit")}
        expect(
            title,
            found == want and plain in {"200", "000"},
            f"said {sorted(found) or 'nothing'}, the kubelet did {sorted(want) or 'nothing'}; without a sign-in port "
            f"10250 answered {pods} and {PORT} {plain}, and {signed} to an account without rights; "
            f"configz {keys} anonymous={got['authentication']['anonymous']} mode={got['authorization'].get('mode')}",
        )
        alone = nodes.report([], [(node, load_documents(raw))])
        expect(
            f"{title}, settings read in full",
            not alone["notDetermined"] and nodes.exit_code(alone) == (1 if want else 0),
            f"{alone['verdict']}; not determined: {alone['notDetermined']}",
        )
        return found

    try:
        expect("as kind made it is closed", not look("as kind made it"), "")
        restart(node, changed(True, "AlwaysAllow", PORT))
        expect("opened is found", look("opened on purpose") == {"kubelet-open", "kubelet-read-only-port"}, "")
        restart(node, changed(False, "AlwaysAllow", 0))
        expect("half open is found", look("signed in is enough") == {"kubelet-allows-everyone-signed-in"}, "")
        restart(node, changed(True, "Webhook", 0))
        expect("anonymous is found", look("no sign-in, no rights") == {"kubelet-anonymous"}, "")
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
    pretty = re.search(r'^PRETTY_NAME="?([^"\n]*)', on(node, "cat", "/etc/os-release"), re.M)
    expect("the system is the node's own", bool(pretty) and first.image == pretty[1], f"{first.image!r}")
    order(node, held, expect)
    whole = nodes.report([("nodes.yaml", documents_from_objects([d.data for d in load_documents(held)]))])
    print(f"::notice title=posture nodes on this cluster::{nodes.text(whole)[:900]}".replace("\n", "%0A"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
