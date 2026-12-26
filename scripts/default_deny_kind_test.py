#!/usr/bin/env python3
"""Hold `kube-noob policy default-deny` to a real cluster with Cilium and Hubble (G674).

Small servers talk to each other, to the API server and to a server outside the cluster, while Hubble watches. The
command writes its steps from that, they are applied one after the other, and after each one every connection that is
needed is tried again. At the end each other connection must be closed, and the Pods must come back after they are
deleted.

Usage: python scripts/default_deny_kind_test.py --image kindest/node:...   (needs kind, kubectl, helm and Docker)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

Obj = dict[str, Any]
CLUSTER = "kn-deny"
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.47"
CHART, CHART_VERSION = "https://helm.cilium.io/", "1.19.3"
DOCKER, KIND, KUBECTL, HELM = (shutil.which(x) or x for x in ("docker", "kind", "kubectl", "helm"))
KINDS = "nodes,namespaces,pods,deployments.apps,statefulsets.apps,daemonsets.apps,replicasets.apps,jobs.batch,"
KINDS += "cronjobs.batch,services,endpointslices,networkpolicies.networking.k8s.io,ingresses.networking.k8s.io,"
KINDS += "validatingwebhookconfigurations,mutatingwebhookconfigurations,apiservices,customresourcedefinitions"
OUTSIDE = 9099
NODES = f"""kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: {CLUSTER}
networking: {{disableDefaultCNI: true}}
nodes:
  - role: control-plane
  - role: worker
  - role: worker
"""
#: Who, and whom it asks while Hubble watches.
USED = [
    ("web/front", "orders.shop:80"), ("web/front", "orders.shop.svc.cluster.local:80"), ("shop/orders", "db:5432"),
    ("shop/orders", "OUTSIDE"), ("shop/operator", "kubernetes.default:443"), ("shop/db", "db:5432"),
]  # fmt: skip
#: Nobody does it in the window, and a manifest names the Service.
DECLARED = [("web/report", "db.shop:5432")]
CLOSED = [
    ("web/front", "db.shop:5432"), ("shop/idle", "orders:80"), ("shop/idle", "db:5432"),
    ("shop/orders", "front.web:80"), ("web/front", "OUTSIDE"), ("shop/idle", "OUTSIDE"),
    ("shop/orders", "kubernetes.default:443"),
    ("web/report", "orders.shop:80"),
]  # fmt: skip


def run(*args: str, stdin: str | None = None, check: bool = True, timeout: int = 420) -> str:
    p = subprocess.run(args, input=stdin, capture_output=True, text=True, check=False, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)[:300]}: {(p.stderr or p.stdout)[-1500:]}")
    return p.stdout


def app(
    ns: str, name: str, port: int = 80, kind: str = "Deployment", env: Obj | None = None, **front: Any
) -> list[Obj]:
    meta, labels = {"name": name, "namespace": ns}, {"app": name}
    box = {"name": "c", "image": IMAGE, "args": ["netexec", "--http-port=8080"], "ports": [{"containerPort": 8080}],
           "env": [{"name": k, "value": v} for k, v in (env or {}).items()],
           "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 2}}  # fmt: skip
    pod = {"terminationGracePeriodSeconds": 0, "containers": [box]}
    spec: Obj = {"replicas": 1, "selector": {"matchLabels": labels},
                 "template": {"metadata": {"labels": labels}, "spec": pod}}  # fmt: skip
    if kind == "StatefulSet":
        spec["serviceName"] = name
    service = {"selector": labels, "ports": [{"port": port, "targetPort": 8080}], **front}
    return [{"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": spec},
            {"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": service}]  # fmt: skip


def world() -> list[Obj]:
    spaces = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in ("web", "shop")]
    yearly = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {
        "name": "yearly", "namespace": "shop"}, "spec": {
            "schedule": "0 0 1 1 *", "suspend": True, "jobTemplate": {"spec": {"template": {
            "metadata": {"labels": {"app": "yearly"}}, "spec": {
                "restartPolicy": "Never", "containers": [{"name": "c", "image": IMAGE}]}}}}}}  # fmt: skip
    return [
        *spaces, *app("web", "front", type="NodePort"), *app("web", "report", env={"DB": "tcp://db.shop.svc:5432"}),
        *app("shop", "orders"), *app("shop", "db", 5432, "StatefulSet"), *app("shop", "operator"),
        *app("shop", "idle"), yearly,
    ]  # fmt: skip


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


def reaches(who: str, where: str, tries: int = 1) -> bool:
    """Whether a Pod can connect. One that is needed is tried again, one that is closed must fail each time."""
    ns, name = who.split("/")
    kind = "statefulset" if name == "db" else "deploy"
    for _ in range(tries):
        words = ["-n", ns, "exec", f"{kind}/{name}", "--", "/agnhost", "connect", where, "--timeout=3s"]
        p = subprocess.run([KUBECTL, *words], capture_output=True, text=True, check=False, timeout=60)
        if p.returncode == 0:
            return True
        time.sleep(1)
    return False


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def flows(home: Path) -> list[str]:
    """What Hubble holds on each node."""
    out = []
    names = run(KUBECTL, "-n", "kube-system", "get", "pods", "-l", "k8s-app=cilium", "-o", "name").split()
    for i, name in enumerate(names):
        held = run(KUBECTL, "-n", "kube-system", "exec", name, "-c", "cilium-agent", "--",
                   "hubble", "observe", "--last", "65535", "-o", "json")  # fmt: skip
        path = home / f"flows-{i}.json"
        path.write_text(held, encoding="utf-8")
        out += ["--flows", str(path)]
        print(f"{name}: {len(held.splitlines())} flows", flush=True)
        for row, n in sorted(shapes(held).items()):
            print(f"  {n:5} {row}")
    return out


def shapes(held: str) -> Counter[str]:
    """What kinds of records there are of the servers' connections: from which end, which way, and about whom."""
    out: Counter[str] = Counter()
    for line in held.splitlines():
        body = json.loads(line)
        f = body.get("flow") or {}
        ends = []
        for side, ip in (("source", "source"), ("destination", "destination")):
            e = f.get(side) or {}
            who = f"{e.get('namespace')}/{e.get('pod_name')}" if e.get("pod_name") else ""
            if not who:
                who = ",".join(x for x in e.get("labels") or [] if x.startswith("reserved:")) or "?"
            ends.append(f"{who} {(f.get('IP') or {}).get(ip)}")
        if not any(x.startswith(("web/", "shop/")) for x in ends):
            continue
        proto, l4 = next(iter((f.get("l4") or {"none": {}}).items()))
        ports = [p if (p := l4.get(k)) and p < 30000 else "high" for k in ("source_port", "destination_port")]
        flags = "+".join(sorted(k for k, v in (l4.get("flags") or {}).items() if v))
        out[f"{body.get('node_name')} {f.get('verdict')} {f.get('traffic_direction')} reply={f.get('is_reply')} "
            f"{f.get('trace_observation_point')} {f.get('trace_reason')} {proto} {ends[0]}:{ports[0]} -> "
            f"{ends[1]}:{ports[1]} {flags} {f.get('drop_reason_desc') or ''}"] += 1  # fmt: skip
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", default="")
    a = parser.parse_args()
    home = Path(a.out or tempfile.mkdtemp(prefix="deny-kind-"))
    home.mkdir(parents=True, exist_ok=True)
    os.environ["KUBECONFIG"] = str(home / "admin")
    problems: list[str] = []

    def expect(what: str, ok: bool, detail: object = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else detail}", flush=True)
        problems.extend([] if ok else [f"{what}: {detail}"])

    try:
        run(KIND, "create", "cluster", "--config", "-", "--image", a.image, stdin=NODES, timeout=600)
        run(HELM, "install", "cilium", "cilium", "--repo", CHART, "--version", CHART_VERSION, "-n", "kube-system",
            "--set", "image.pullPolicy=IfNotPresent", "--set", "ipam.mode=kubernetes", "--set", "operator.replicas=1",
            "--set", "hubble.eventBufferCapacity=65535", "--wait", "--timeout", "10m", timeout=700)  # fmt: skip
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=300s")
        run(KUBECTL, "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": world()}))
        for ns in ("web", "shop"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Ready", "pods", "--all", "--timeout=300s")
        nodes = json.loads(run(DOCKER, "network", "inspect", "kind"))[0]["IPAM"]["Config"]
        gate = next(c["Gateway"] for c in nodes if ":" not in c.get("Gateway", ":"))

        threading.Thread(target=HTTPServer((gate, OUTSIDE), _Hello).serve_forever, daemon=True).start()

        def at(where: str) -> str:
            return f"{gate}:{OUTSIDE}" if where == "OUTSIDE" else where

        def tried(pairs: list[tuple[str, str]], tries: int) -> dict[tuple[str, str], bool]:
            with ThreadPoolExecutor(6) as pool:
                return dict(zip(pairs, pool.map(lambda p: reaches(p[0], at(p[1]), tries), pairs), strict=True))

        def cut(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
            return [p for p, ok in tried(pairs, 3).items() if not ok]

        # Only what is used: that the others work without a policy as well is seen at the end, after the undo.
        expect("before, what is used works", not (bad := cut(USED)), bad)
        time.sleep(3)
        start = now()
        time.sleep(2)
        for _ in range(3):
            expect("what is used works", not (bad := cut(USED)), bad)
        port = run(KUBECTL, "-n", "web", "get", "svc", "front", "-o", "jsonpath={.spec.ports[0].nodePort}")
        address = "{{.NetworkSettings.Networks.kind.IPAddress}}"
        node = run(DOCKER, "inspect", "-f", address, f"{CLUSTER}-worker").strip()
        time.sleep(2)
        end = now()
        time.sleep(15)  # each node has to show a record after the window: its probes and lookups do
        watched = flows(home)
        (home / "export.json").write_text(run(KUBECTL, "get", KINDS, "-A", "-o", "json"), encoding="utf-8")
        words = [sys.executable, "-m", "kube_noob.cli", "policy", "default-deny", "-f", str(home / "export.json"),
                 *watched, "--flows-unfiltered", "--window-start", start, "--window-end", end, "--egress",
                 "--complete", "-n", "web", "-n", "shop"]  # fmt: skip
        steps = home / "steps"
        p = subprocess.run([*words, "-o", str(steps)], capture_output=True, text=True, check=False, timeout=300)
        print(p.stdout, p.stderr, flush=True)
        r = json.loads(subprocess.run([*words, "--format", "json"], capture_output=True, text=True, check=False).stdout)
        expect("two steps, for web and shop", {s["namespace"] for s in r["steps"]} == {"web", "shop"}, r["steps"])
        still = [x for s in r["steps"] for x in s["leftOpen"] if "CronJob/shop/yearly" not in x]
        expect("only what never ran is left open", not still, r["notDetermined"])
        kept = " ".join(x for s in r["steps"] for x in s["keptDeclared"])
        expect("what nobody used is kept by name", "names Service shop/db" in kept and "NodePort" in kept, kept)
        for path in sorted(steps.glob("*.yaml")):
            print(path.read_text(encoding="utf-8"), flush=True)

        # `posture netpol` reads the same flows (G675). What it proposes has to let in who was seen asking.
        words = [sys.executable, "-m", "kube_noob.cli", "posture", "netpol", "-f", str(home / "export.json"), *watched,
                 "--flows-unfiltered", "--window-start", start, "--window-end", end, "-n", "web", "-n", "shop",
                 "--format", "json"]  # fmt: skip
        p = subprocess.run(words, capture_output=True, text=True, check=False, timeout=300)
        found = {w["workload"]: w for w in json.loads(p.stdout)["workloads"]} if p.stdout else {}
        for name in ("Deployment/shop/orders", "StatefulSet/shop/db"):
            w = found.get(name, {})
            used = w.get("directions", {}).get("ingress", {}).get("allowedAndUsed")
            shown = {k: w.get(k) for k in ("unwitnessed", "proposal")}
            expect(f"posture netpol sees who asks {name}", bool(used), p.stderr or shown)
            policy = (w.get("proposal") or {}).get("policy")
            expect(f"and does not close {name}", policy is None or bool(policy["spec"]["ingress"]), policy)
            print(json.dumps(shown)[:1500], flush=True)

        needed = [*USED, *DECLARED]
        for path in sorted(steps.glob("*.yaml")):
            print(run(KUBECTL, "apply", "-f", str(path)), flush=True)
            time.sleep(8)
            expect(f"after {path.name} what is needed works", not (bad := cut(needed)), bad)
        try:
            with socket.create_connection((node, int(port)), 5):
                front = ""
        except OSError as exc:
            front = str(exc)
        expect("the NodePort answers from outside", not front, front)
        still = [p for p, ok in tried(CLOSED, 1).items() if ok]
        expect("everything else is closed", not still, still)
        for ns in ("web", "shop"):
            run(KUBECTL, "-n", ns, "delete", "pods", "--all", "--wait=true")
            p = subprocess.run([KUBECTL, "-n", ns, "wait", "--for=condition=Ready", "pods", "--all", "--timeout=120s"],
                               capture_output=True, text=True, check=False)  # fmt: skip
            expect(f"new Pods of {ns} get ready", p.returncode == 0, p.stderr)
        expect("and what is needed works for them", not (bad := cut(needed)), bad)
        for path in sorted(steps.glob("*.yaml")):
            run(KUBECTL, "delete", "-f", str(steps / "undo" / path.name))
            expect(f"while {path.name} is undone what is needed works", not (bad := cut(needed)), bad)
        time.sleep(8)
        expect("without the steps all of it is open", not (bad := cut(CLOSED)), bad)
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], capture_output=True, check=False, timeout=180)
    for x in problems:
        print(f"::error title=policy default-deny::{x[:900]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
