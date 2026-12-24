#!/usr/bin/env python3
"""Hold what `kube-noob respond` says and writes to a real cluster (G645).

Each case makes a pod that is under suspicion, asks what to do, runs the scripts that are printed and looks at what
happens: which connections are still possible, which tokens the API server still takes, and what the pod's owner does.
The usual advice, a policy that denies everything, is tried first where another policy allows something, and must fail:
a case in which it does not fail shows nothing.

Usage: python scripts/respond_kind_test.py --out respond.json   (needs kubectl on a disposable cluster whose network
plugin enforces NetworkPolicy, as kind's own does; --no-network leaves out the case that needs it)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

Obj = dict[str, Any]
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.47"
SHELL = shutil.which("sh") or "/bin/sh"


def labelled(ns: str, app: str) -> list[Obj]:
    return [p for p in kind.items("pods", ns) if (p["metadata"].get("labels") or {}).get("app") == app
            and not p["metadata"].get("deletionTimestamp")]  # fmt: skip


def workload(what: str, ns: str, name: str, replicas: int, **spec: Any) -> Obj:
    box = {"name": "c", "image": IMAGE, "args": ["netexec", "--http-port=8080"]}
    template = {"metadata": {"labels": {"app": name}},
                "spec": {"terminationGracePeriodSeconds": 0, "containers": [box], **spec}}  # fmt: skip
    more = {"serviceName": name} if what == "StatefulSet" else {}
    spec = {"replicas": replicas, "selector": {"matchLabels": {"app": name}}, "template": template, **more}
    return {"apiVersion": "apps/v1", "kind": what, "metadata": {"name": name, "namespace": ns}, "spec": spec}


def ready(ns: str, what: str) -> None:
    kind.kubectl("-n", ns, "rollout", "status", what, "--timeout=240s")


def ask(ns: str, pod: str, *args: str) -> tuple[Obj, dict[str, str]]:
    """The report, and the script of each step, as a user gets them."""
    base = [kind.KUBE_NOOB, "--cluster-enabled"]
    said = subprocess.run([*base, "--format", "json", "respond", pod, "-n", ns, *args], capture_output=True, text=True,
                          timeout=300, check=False)  # fmt: skip
    if said.returncode not in {0, 1, 5}:
        raise RuntimeError(f"respond ended with {said.returncode}: {said.stderr[:400]}")
    report = json.loads(said.stdout)
    scripts = {}
    for step in report["scripts"]:
        done = subprocess.run([*base, "respond", pod, "-n", ns, *args, "--script", step], capture_output=True,
                              text=True, timeout=300, check=False)  # fmt: skip
        scripts[step] = done.stdout
    return report, scripts


def run(script: str, cwd: Path | None = None) -> None:
    env = {**os.environ, "PATH": f"{Path(kind.KUBECTL).parent}:{os.environ['PATH']}"}
    done = subprocess.run([SHELL], input=script, capture_output=True, text=True, timeout=300, check=False, env=env,
                          cwd=cwd)  # fmt: skip
    if done.returncode:
        raise RuntimeError(f"the script ended with {done.returncode}: {(done.stderr or done.stdout)[:400]}")


def connects(ns: str, pod: str, address: str) -> bool:
    done = subprocess.run([kind.KUBECTL, "-n", ns, "exec", pod, "--", "/agnhost", "connect", f"{address}:8080",
                           "--timeout=2s"], capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    return done.returncode == 0


def until(what: Callable[[], bool], seconds: float = 60) -> bool:
    end = time.monotonic() + seconds
    while not what():
        if time.monotonic() > end:
            return False
        time.sleep(1)
    return True


def quarantine(ns: str) -> list[str]:
    every: Obj = {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [{}], "egress": [{}]}
    kind.apply([workload("Deployment", ns, "web", 3), workload("Deployment", ns, "client", 1),
                {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                 "metadata": {"name": "allow-all", "namespace": ns}, "spec": every}])  # fmt: skip
    ready(ns, "deploy/web")
    ready(ns, "deploy/client")
    client = labelled(ns, "client")[0]["metadata"]["name"]
    first, second, well = [(p["metadata"]["name"], p["status"]["podIP"]) for p in labelled(ns, "web")]
    problems = []

    def cut_off(pod: tuple[str, str]) -> bool:
        return not connects(ns, client, pod[1]) and not connects(ns, pod[0], well[1])

    if not until(lambda: connects(ns, client, first[1])):
        return ["the case is not what it says: nothing connects before"]
    report, scripts = ask(ns, first[0])
    if [x["policy"] for x in report["cut"]["stillAllowed"]] != ["allow-all"]:
        problems.append(f"the policy that stays open is not named: {report['cut']['stillAllowed']}")
    if any("enforces a NetworkPolicy" in x for x in report["notDetermined"]):
        problems.append("the cluster's network plugin is not known to it")
    lines = scripts["cut"].splitlines()
    run("\n".join(x for x in lines if " patch networkpolicy/" not in x))  # the usual advice, and no more
    time.sleep(8)
    if cut_off(first):
        problems.append("the case is not what it says: a policy that denies everything was enough")
    run("\n".join(x for x in lines if " patch networkpolicy/" in x))
    if not until(lambda: cut_off(first)):
        problems.append("the pod still connects after the whole script")
    if not connects(ns, client, well[1]):
        problems.append("a pod that is not under suspicion was cut off as well")
    run(ask(ns, second[0])[1]["cut"])
    if not until(lambda: cut_off(second)):
        problems.append("a second pod still connects after its script")
    if not cut_off(first):
        problems.append("the first pod came back when the second was cut off")
    run(ask(ns, first[0])[1]["restore"])
    if not until(lambda: connects(ns, client, first[1])):
        problems.append("restore did not bring the pod back")
    if not cut_off(second):
        problems.append("restore of one pod let the other go")
    run(ask(ns, second[0])[1]["restore"])
    if not until(lambda: connects(ns, client, second[1])):
        problems.append("restore did not bring the second pod back")
    names = {o["metadata"]["name"]: o["spec"]["podSelector"] for o in kind.items("networkpolicies", ns)}
    if set(names) != {"allow-all"} or any((names["allow-all"] or {}).values()):
        problems.append(f"the policies are not as they were: {names}")
    return problems


def takes(token: str) -> bool:
    """Whether the API server takes this token."""
    review = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token}}
    said = json.loads(kind.kubectl("create", "-f", "-", "-o", "json", stdin=json.dumps(review)))
    return bool(said["status"].get("authenticated"))


def token(ns: str) -> list[str]:
    kind.kubectl("-n", ns, "create", "serviceaccount", "app")
    kind.kubectl("-n", ns, "create", "role", "r", "--verb=list", "--resource=configmaps")
    kind.kubectl("-n", ns, "create", "rolebinding", "r", "--role=r", f"--serviceaccount={ns}:app",
                 f"--serviceaccount={ns}:other")  # fmt: skip
    kind.apply([workload("Deployment", ns, "web", 1, serviceAccountName="app")])
    ready(ns, "deploy/web")
    pod = labelled(ns, "web")[0]["metadata"]
    make = ("-n", ns, "create", "token", "app", "--duration=1h")
    bound = kind.kubectl(*make, "--bound-object-kind=Pod", f"--bound-object-name={pod['name']}").strip()
    loose = kind.kubectl(*make).strip()
    who = f"system:serviceaccount:{ns}:app"
    extra = {
        "authentication.kubernetes.io/pod-name": [pod["name"]],
        "authentication.kubernetes.io/pod-uid": [pod["uid"]],
    }
    line = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": "1", "verb": "create",
            "stage": "ResponseComplete", "user": {"username": who, "extra": extra},
            "requestURI": f"/api/v1/namespaces/{ns}/serviceaccounts/app/token", "sourceIPs": ["10.0.0.9"],
            "objectRef": {"resource": "serviceaccounts", "namespace": ns, "name": "app", "subresource": "token"},
            "responseStatus": {"code": 201}, "stageTimestamp": pod["creationTimestamp"].replace("Z", ".5Z"),
            "requestReceivedTimestamp": pod["creationTimestamp"]}  # fmt: skip
    may = ("auth", "can-i", "list", "configmaps", "-n", ns, "--as")
    problems = []
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        log = Path(tmp) / "audit.log"
        log.write_text(json.dumps(line) + "\n", encoding="utf-8")
        report, scripts = ask(ns, pod["name"], "--audit-log", str(log))
        if not report["accountAgain"]:
            problems.append("it does not say that the account has to be made again")
        run(scripts["keep"], Path(tmp))
        kept = next(Path(tmp).glob("evidence-*"))
        summed = subprocess.run([shutil.which("sha256sum") or "sha256sum", "-c", "SHA256SUMS"], cwd=kept,
                                capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
        if summed.returncode or "pod.yaml" not in summed.stdout:
            problems.append(f"the evidence does not match its checksums: {summed.stdout[:200]}")
        run(scripts["rights"])
        if not until(lambda: kind.kubectl(*may, who, check=False).strip() == "no", 20):
            problems.append("the account still has its rights")
        if kind.kubectl(*may, f"system:serviceaccount:{ns}:other", check=False).strip() != "yes":
            problems.append("another account of the same binding lost its rights")
        if not (takes(bound) and takes(loose)):
            problems.append("the case is not what it says: a token was refused before the pod was ended")
        run(scripts["end"])
        if not until(lambda: not takes(bound), 30):
            problems.append("the pod's token is still taken after it ended")
        if not takes(loose):
            problems.append("the case is not what it says: a token that names no pod ended with the pod")
        # The pod is gone now, and is asked about by what was kept of it.
        report, scripts = ask(ns, pod["name"], "--audit-log", str(log), "--pod-file", str(kept / "pod.yaml"))
        if not report["ended"] or scripts["end"].count("kubectl"):
            problems.append("it does not know that the pod was ended")
        run(scripts["account"])
        if not until(lambda: not takes(loose), 30):
            problems.append("a token that names no pod is still taken after the account was made again")
        if not any(o["metadata"]["name"] == "app" for o in kind.items("serviceaccounts", ns)):
            problems.append("the account is gone")
    return problems


def stateful(ns: str) -> list[str]:
    kind.apply([workload("StatefulSet", ns, "db", 2)])
    ready(ns, "statefulset/db")
    problems = []
    report, scripts = ask(ns, "db-0")
    if not any("one pod less until this one is deleted" in x for x in report["breaks"]):
        problems.append(f"it does not say that no other pod is made: {report['breaks']}")
    run(scripts["cut"])
    time.sleep(15)
    if (n := len(labelled(ns, "db"))) != 1:
        problems.append(f"the case is not what it says: {n} pods of the StatefulSet are there")
    run(ask(ns, "db-0")[1]["end"])
    if not until(lambda: len(labelled(ns, "db")) == 2):
        problems.append("no other pod was made after the first was ended")
    return problems


CASES: dict[str, Callable[[str], list[str]]] = {
    "respond-quarantine": quarantine, "respond-token": token, "respond-statefulset": stateful,
}  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--no-network", action="store_true")
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: dict[str, list[str]] = {}
    for name, case in CASES.items():
        if a.no_network and case is quarantine:
            continue
        ns = f"kn-{name}"
        try:
            kind.kubectl("create", "namespace", ns)
            record[name] = case(ns)
        except (OSError, RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            record[name] = [f"the case did not run: {exc}"]
        finally:
            kind.kubectl("delete", "namespace", ns, "--wait=false", check=False)
        print(f"{'FAIL' if record[name] else 'ok  '} {name}: {'; '.join(record[name]) or 'as it says'}", flush=True)
        for p in record[name]:
            print(f"::error title=respond {name} on {version}::{p}")
    a.out.write_text(json.dumps({"kubernetes": version, "cases": record}, indent=1) + "\n", encoding="utf-8")
    right = sum(not p for p in record.values())
    print(f"::notice title=respond on {version}::{right} of {len(record)} cases went as it says")
    return 0 if right == len(record) else 1


if __name__ == "__main__":
    sys.exit(main())
