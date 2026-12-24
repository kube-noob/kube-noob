#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of a changed NetworkPolicy to the connections of a real cluster (G628).

Each case runs four small servers in two namespaces and tries every connection between them, a lookup in the cluster's
DNS and an address outside the pod network. It asks `kube-noob plan` about one change of a policy, makes the change with
the same command and tries again. Every connection that stopped or started must be one plan named, and no other.

Usage: python scripts/paths_kind_test.py --out paths.json   (needs kubectl on a disposable cluster whose network plugin
enforces NetworkPolicy, as kind's own does)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

Obj = dict[str, Any]
Path_ = tuple[str, str]  # who, and where to: a Service, "dns" or "outside"

IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.47"
INGRESS, EGRESS = ["Ingress"], ["Egress"]
DNS: Obj = {"to": [{"namespaceSelector": {}}], "ports": [{"port": 53, "protocol": "UDP"}]}


def _in(*apps: str) -> Obj:
    return {"from": [{"podSelector": {"matchLabels": {"app": a}}} for a in apps]}


def _out(*apps: str) -> Obj:
    return {"to": [{"podSelector": {"matchLabels": {"app": a}}} for a in apps]}


#: name, the policies before (name: (app, spec)), the ones applied, or the words after `kubectl` instead, and the
#: verdict.
CASES: list[tuple[str, Obj, Obj | str, str]] = [
    ("path-client-forgotten", {}, {"db": ("db", {"ingress": [_in("job")]})}, "deny"),
    ("path-all-closed", {}, {"db": ("db", {"policyTypes": INGRESS})}, "deny"),
    ("path-dns-forgotten", {}, {"web": ("web", {"policyTypes": EGRESS, "egress": [_out("db")]})}, "deny"),
    ("path-dns-allowed", {}, {"web": ("web", {"policyTypes": EGRESS, "egress": [_out("db"), DNS]})}, "not-determined"),
    ("path-delete-the-allow", {"deny": ("", {"policyTypes": INGRESS}), "db": ("db", {"ingress": [_in("web")]})},
     "delete networkpolicy db", "deny"),
    ("path-delete-the-only", {"db": ("db", {"ingress": [_in("web")]})}, "delete networkpolicy db", "deny"),
    ("path-one-more", {"db": ("db", {"ingress": [_in("web")]})}, {"db": ("db", {"ingress": [_in("web", "job")]})},
     "allow"),
    ("path-other-namespace", {"db": ("db", {"ingress": [_in("web"), {"from": [{"namespaceSelector": {}}]}]})},
     {"db": ("db", {"ingress": [_in("web")]})}, "not-determined"),
    ("path-types-left-out", {"db": ("db", {"ingress": [_in("web")]})},
     {"db": ("db", {"ingress": [_in("web")], "egress": [_out("web")]})}, "allow"),
    ("path-wrong-port", {}, {"db": ("db", {"ingress": [{"ports": [{"port": 80}]}]})}, "deny"),
    ("path-patch", {"db": ("db", {"ingress": [_in("web", "job")]})},
     "patch networkpolicy db --type merge -p '" + json.dumps({"spec": {"ingress": [_in("web")]}}) + "'",
     "not-determined"),
]  # fmt: skip


def app(ns: str, name: str, env: Obj | None = None) -> list[Obj]:
    meta, labels = {"name": name, "namespace": ns}, {"app": name}
    box = {"name": "c", "image": IMAGE, "args": ["netexec", "--http-port=8080"], "ports": [{"containerPort": 8080}],
           "env": [{"name": k, "value": v} for k, v in (env or {}).items()],
           "readinessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 1}}  # fmt: skip
    template = {"metadata": {"labels": labels}, "spec": {"terminationGracePeriodSeconds": 0, "containers": [box]}}
    spec = {"replicas": 1, "selector": {"matchLabels": labels}, "template": template}
    front = {"selector": labels, "ports": [{"port": 80, "targetPort": 8080}]}
    return [{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": spec},
            {"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": front}]  # fmt: skip


def policies(ns: str, held: Obj) -> list[Obj]:
    return [
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": n, "namespace": ns},
         "spec": {"podSelector": {"matchLabels": {"app": who}} if who else {}, **spec}}
        for n, (who, spec) in held.items()
    ]  # fmt: skip


class Case:
    def __init__(self, name: str) -> None:
        self.a, self.b = f"kn-{name}", f"kn-{name}-b"
        self.clients = {f"{self.a}/web": "", f"{self.a}/db": "", f"{self.a}/job": "", f"{self.b}/mon": ""}

    def start(self) -> None:
        for ns in (self.a, self.b):
            kind.kubectl("create", "namespace", ns)
        kind.apply([*app(self.a, "db"), *app(self.a, "web", {"DB_HOST": "db"}), *app(self.a, "job"),
                    *app(self.b, "mon")])  # fmt: skip
        for who in self.clients:
            ns, name = who.split("/")
            kind.kubectl("-n", ns, "rollout", "status", f"deploy/{name}", "--timeout=240s")
            self.clients[who] = kind.items("services", ns)[0]["spec"]["clusterIP"] if ns == self.b else next(
                s["spec"]["clusterIP"] for s in kind.items("services", ns) if s["metadata"]["name"] == name)  # fmt: skip

    def open(self) -> set[Path_]:
        """Every connection that is possible at this moment."""
        api = kind.items("endpointslices.discovery.k8s.io", "default")[0]
        outside = f"{api['endpoints'][0]['addresses'][0]}:{api['ports'][0]['port']}"

        def one(who: str) -> set[Path_]:
            ns, name = who.split("/")
            to = {f"Service {o}": f"{ip}:80" for o, ip in self.clients.items() if o != who}
            to |= {"dns": "kubernetes.default.svc.cluster.local:443", "outside": outside}
            # REFUSED and a closed connection are answers too: only a timeout or a failed lookup is a path that is shut.
            line = " & ".join(f"(r=$(/agnhost connect {at} --timeout=3s 2>&1) && echo 'OK|{t}' || echo \"$r|{t}\")"
                              for t, at in to.items())  # fmt: skip
            said = kind.kubectl("-n", ns, "exec", f"deploy/{name}", "--", "sh", "-c", f"{line} & wait")
            rows = dict(x.rsplit("|", 1)[::-1] for x in said.splitlines() if "|" in x)
            if set(rows) != set(to):
                raise RuntimeError(f"{who} answered for {sorted(rows)}: {said[-300:]}")
            # A lookup that worked and a connection that did not still says DNS is there.
            return {(who, t) for t, r in rows.items() if r == "OK" or (t == "dns" and "DNS" not in r)}

        with ThreadPoolExecutor(4) as pool:
            return set().union(*pool.map(one, self.clients))

    def settled(self) -> set[Path_]:
        """The plugin takes a moment to follow a policy: read until three readings in a row agree."""
        last, same, end = self.open(), 0, time.monotonic() + 120
        while same < 2 and time.monotonic() < end:
            time.sleep(4)
            now = self.open()
            same, last = (same + 1 if now == last else 0), now
        return last


def told(said: Obj, clients: list[str]) -> tuple[set[Path_], set[Path_]]:
    """The connections plan says stop, and those it says start."""
    shut: set[Path_] = set()
    opened: set[Path_] = set()
    for text in [*said["breaks"], *said["notDetermined"], *said["notes"]]:
        by = re.findall(r"Deployment (\S+?)(?=,| and | may)", text.split(" may ")[0] + " may")
        if m := re.match(r"nobody may reach (Service \S+):80 any more", text):
            shut |= {(c, m[1]) for c in clients if f"Service {c}" != m[1]}
        elif m := re.search(r"may no longer reach (Service [^\s:]+):80", text):
            shut |= {(c, m[1]) for c in by}
        elif "may no longer reach the cluster's DNS" in text:
            shut |= {(c, "dns") for c in by}
        elif "may no longer reach addresses outside the cluster" in text:
            shut |= {(c, "outside") for c in by}
        elif m := re.search(r"may reach (Service [^\s:]+):80, and could not before", text):
            opened |= {(c, m[1]) for c in by}
    return shut, opened


def run_case(name: str, held: Obj, change: Obj | str, verdict: str) -> list[str]:
    case, problems = Case(name), []
    case.start()
    if held:
        kind.apply(policies(case.a, held))
    before = case.settled()
    if not held and len(before) != 4 * 5:
        return [f"without a policy only {sorted(before)} is open"]
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        words = change
        if not isinstance(change, str):
            path = Path(tmp) / "policy.json"
            files = {"apiVersion": "v1", "kind": "List", "items": policies(case.a, change)}
            path.write_text(json.dumps(files), encoding="utf-8")
            words = f"apply -f {path.relative_to(Path.cwd())}"
        command = f"kubectl -n {case.a} {words}"
        code, said = kind.noob("plan", command)
        ran = subprocess.run(["/bin/bash", "-c", command], capture_output=True, text=True, timeout=120, check=False)
        if ran.returncode != 0:
            problems.append(f"the command failed: {ran.stderr.strip()[-300:]}")
    time.sleep(3)
    after = case.settled()
    shut, opened = told(said, list(case.clients))
    for what, real, mine in (("stopped", before - after, shut), ("started", after - before, opened)):
        if real != mine:
            problems.append(f"{what} and not said: {sorted(real - mine)}; said and did not: {sorted(mine - real)}")
    if said["verdict"] != verdict or code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        rest = {k: said[k] for k in ("breaks", "opens", "blocks", "notDetermined")}
        problems.append(f"plan says {said['verdict']} (exit {code}), expected {verdict}: {rest}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    server = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: Obj = {"kubernetes": server, "cases": {}}

    def one(case: tuple[str, Obj, Obj | str, str]) -> list[str]:
        try:
            return run_case(*case)
        except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]
        finally:
            for ns in (f"kn-{case[0]}", f"kn-{case[0]}-b"):
                kind.kubectl("delete", "namespace", ns, "--wait=false", check=False)

    with ThreadPoolExecutor(3) as pool:
        for case, problems in zip(CASES, pool.map(one, CASES), strict=True):
            print(f"{'FAIL' if problems else 'ok  '} {case[0]}: {'; '.join(problems) or 'as predicted'}", flush=True)
            for p in problems:
                print(f"::error title=plan {case[0]} on {server}::{p}")
            record["cases"][case[0]] = problems
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    wrong = [n for n, p in record["cases"].items() if p]
    right = f"{len(CASES) - len(wrong)} of {len(CASES)} predictions matched the cluster"
    print(f"::notice title=path accuracy on {server}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
