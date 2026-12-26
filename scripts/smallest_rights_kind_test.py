#!/usr/bin/env python3
"""Hold `kube-noob posture rights` to a real cluster (G683).

Accounts with far too many rights do their work: a program that lists pods and reads one ConfigMap as cluster-admin,
one that applies and removes objects, one that runs a command in a pod, one that acts as somebody else, one that reads
the metrics of a kubelet, and three parts of the cluster itself (CoreDNS, the network of kind and its storage). The
command writes smaller roles from the audit log. They are applied, the old rights are taken away by the script that it
wrote, and everything does its work again, after a restart. Then no account may have been refused anything, and what
it did not use has to be refused. The way back has to give the old rights again.

Usage: python scripts/smallest_rights_kind_test.py --image kindest/node:...   (needs kind, kubectl and Docker)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import record_attacks as rec
import unseen_kind_test as base
from record_attacks import IMAGE, RBAC, Lab, _yaml, log, obj
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBE_NOOB, KUBECTL, run

Obj = dict[str, Any]
KINDS = ("pods,replicasets,deployments,daemonsets,statefulsets,jobs,cronjobs,serviceaccounts,roles,clusterroles,"
         "rolebindings,clusterrolebindings")  # fmt: skip
#: Parts of every kind cluster, whose roles somebody else wrote
PARTS = ("kube-system/coredns", "kube-system/kindnet", "local-path-storage/local-path-provisioner-service-account")
#: account -> the kind of its binding, its role, or the rules of one of its own
WORKERS: dict[str, tuple[str, Any]] = {
    "reporter": ("ClusterRoleBinding", "cluster-admin"),
    "applier": ("RoleBinding", [{"apiGroups": ["", "apps"], "resources": ["*"], "verbs": ["*"]}]),
    "scraper": ("ClusterRoleBinding", [
        {"apiGroups": [""], "resources": ["nodes", "nodes/metrics", "nodes/stats", "nodes/proxy", "pods", "secrets"],
         "verbs": ["get", "list", "watch"]}, {"nonResourceURLs": ["/metrics", "/metrics/*"], "verbs": ["get"]}]),
    "runner": ("RoleBinding", [{"apiGroups": [""], "resources": ["pods", "pods/exec", "pods/log", "secrets"],
                                "verbs": ["get", "list", "watch", "create", "delete"]}]),
    "proxy": ("ClusterRoleBinding", [{"apiGroups": [""], "resources": ["users", "groups", "serviceaccounts", "secrets"],
                                      "verbs": ["impersonate", "get"]}]),
    "giver": ("RoleBinding", "admin"),
}  # fmt: skip


def world() -> list[Obj]:
    out = [obj("v1", "Namespace", "work")]
    for name, (kind, role) in WORKERS.items():
        ns = "work" if kind == "RoleBinding" else ""
        own = isinstance(role, list)
        if own:
            out.append(obj(f"{RBAC}/v1", kind.removesuffix("Binding"), name, ns, rules=role))
        ref = {"apiGroup": RBAC, "kind": kind.removesuffix("Binding") if own else "ClusterRole",
               "name": name if own else role}  # fmt: skip
        out.append(obj("v1", "ServiceAccount", name, "work"))
        out.append(obj(f"{RBAC}/v1", kind, name, ns, roleRef=ref, subjects=[
            {"kind": "ServiceAccount", "name": name, "namespace": "work"}]))  # fmt: skip
    # A binding that somebody else needs, too
    out.append(obj(f"{RBAC}/v1", "RoleBinding", "both", "work", roleRef={
        "apiGroup": RBAC, "kind": "ClusterRole", "name": "edit"}, subjects=[
        {"kind": "User", "name": "alice", "apiGroup": RBAC},
        {"kind": "ServiceAccount", "name": "runner", "namespace": "work"}]))  # fmt: skip
    out.append(obj("v1", "ConfigMap", "settings", "work", data={"a": "b"}))
    out.append(rec.deployment("web", "work"))
    return out


class Work:
    """What each account does. The same words before and after, so nothing may be refused after."""

    def __init__(self, lab: Lab) -> None:
        self.lab, self.logins = lab, {}
        for name in WORKERS:
            token = run(KUBECTL, "-n", "work", "create", "token", name, "--duration=3h").strip()
            self.logins[name] = (lab.login(name, token), token)

    def as_(self, name: str, *words: str, stdin: str | None = None) -> str:
        return run(KUBECTL, "--kubeconfig", self.logins[name][0], *words, stdin=stdin)

    def round(self) -> None:
        self.as_("reporter", "get", "pods", "-A", "-o", "name")
        self.as_("reporter", "-n", "work", "get", "configmap", "settings", "-o", "name")
        # A watch, which begins with a list
        with contextlib.suppress(subprocess.TimeoutExpired):
            subprocess.run([KUBECTL, "--kubeconfig", self.logins["reporter"][0], "-n", "work", "get", "deployments",
                            "-w"], capture_output=True, timeout=5, check=False)  # fmt: skip
        made = _yaml(obj("v1", "ConfigMap", "applied", "work", data={"now": datetime.now(UTC).isoformat()}))
        self.as_("applier", "apply", "--server-side", "-f", "-", stdin=made)
        self.as_("applier", "-n", "work", "delete", "configmap", "applied")
        self.as_("runner", "-n", "work", "exec", self.lab.pod("web", "work"), "--", "true")
        self.as_("proxy", "--as=alice", "-n", "work", "get", "configmap", "settings", "-o", "name")
        node = f"{CLUSTER}-control-plane"
        token = self.logins["scraper"][1]
        self.as_("scraper", "get", "nodes", "-o", "name")
        seen = run(DOCKER, "exec", node, "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H",
                   f"Authorization: Bearer {token}", "https://127.0.0.1:10250/metrics")  # fmt: skip
        if seen.strip() != "200":
            raise RuntimeError(f"the kubelet answered {seen} for its metrics")
        self.as_("giver", "-n", "work", "create", "rolebinding", "viewers", "--clusterrole=view", "--user=eve")
        self.as_("giver", "-n", "work", "delete", "rolebinding", "viewers")
        self.parts()

    def parts(self) -> None:
        """Storage is made and removed, a name is looked up, and a pod gets an address."""
        claim = obj("v1", "PersistentVolumeClaim", "disk", "work", spec={
            "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}})  # fmt: skip
        ask = "nslookup kubernetes.default.svc.cluster.local && echo written > /disk/a && sleep 1"
        pod = obj("v1", "Pod", "user", "work", spec={
            "restartPolicy": "Never", "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "disk"}}],
            "containers": [{"name": "c", "image": IMAGE, "command": ["sh", "-c", ask],
                            "volumeMounts": [{"name": "d", "mountPath": "/disk"}]}]})  # fmt: skip
        run(KUBECTL, "apply", "-f", "-", stdin=_yaml(claim, pod))
        run(KUBECTL, "-n", "work", "wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/user", "--timeout=240s")
        run(KUBECTL, "-n", "work", "delete", "pod/user", "pvc/disk", "--wait=true", "--timeout=120s")
        for _ in range(40):
            if not run(KUBECTL, "get", "pv", "-o", "name").strip():
                return
            time.sleep(3)
        raise RuntimeError("the volume was not removed")


def restart_parts() -> None:
    for ns, what in (("kube-system", "deployment/coredns"), ("kube-system", "daemonset/kindnet"),
                     ("local-path-storage", "deployment/local-path-provisioner")):  # fmt: skip
        run(KUBECTL, "-n", ns, "rollout", "restart", what)
        run(KUBECTL, "-n", ns, "rollout", "status", what, "--timeout=240s")


def refused(lines: list[str], since: datetime) -> list[str]:
    out = []
    for line in lines:
        e = json.loads(line)
        at = datetime.fromisoformat(e["requestReceivedTimestamp"].replace("Z", "+00:00"))
        who = e["user"].get("username", "").removeprefix("system:serviceaccount:").replace(":", "/")
        mine = who in PARTS or who.removeprefix("work/") in WORKERS
        if at >= since and mine and (e.get("responseStatus") or {}).get("code") in (401, 403):
            out.append(f"{who}: {e['verb']} {e.get('requestURI')}")
    return out


def judge(home: Path, lines: list[str], *more: str) -> tuple[int, Obj]:
    (home / "audit.log").write_text("\n".join(lines), encoding="utf-8")
    (home / "export.yaml").write_text(run(KUBECTL, "get", KINDS, "-A", "-o", "yaml"), encoding="utf-8")
    mine = [x for name in [*(f"work/{w}" for w in WORKERS), *PARTS] for x in ("--for", name)]
    line = [KUBE_NOOB, "--format", "json", "posture", "rights", "-f", str(home / "export.yaml"), "--audit-log",
            str(home / "audit.log"), "--days", "0", "--every-api-server", *mine, *more]  # fmt: skip
    p = subprocess.run(line, capture_output=True, text=True, timeout=300, check=False)
    if p.returncode not in (0, 1, 5):
        raise RuntimeError(f"posture rights exited {p.returncode}: {p.stderr[-2000:]}")
    return p.returncode, json.loads(p.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="smallest-rights-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = rec.POLICY
    failed = 0

    def say(what: str, ok: bool, detail: object = "") -> None:
        nonlocal failed
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else str(detail)[:3000]}", flush=True)

    def may(who: str, *words: str) -> bool:
        ns, _, name = who.partition("/")
        answer = run(KUBECTL, "auth", "can-i", *words, f"--as=system:serviceaccount:{ns}:{name}", check=False)
        return answer.strip() == "yes"

    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        run(KUBECTL, "apply", "-f", "-", stdin=_yaml(*world()))
        run(KUBECTL, "-n", "work", "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        work = Work(Lab(home))
        work.round()
        time.sleep(4)
        out = home / "smaller"
        code, r = judge(home, log(), "--output-dir", str(out))
        for x in r["accounts"]:
            print(f"{x['account']}: {x['state']}, holds {x['holds']}, used {x['used']}, waits {x['waits']}")
            for n in x["needs"]:
                what = n.get("path") or f"{n['resource']} {n.get('name', '')}"
                print(f"    {n['verb']} {what} in {n['namespace'] or 'all'}: {n['why']}", flush=True)
        states = {x["account"]: x["state"] for x in r["accounts"]}
        say("it finds rights that nobody uses", code == 1, r["notDetermined"])
        want = {**{f"work/{w}": "ready" for w in WORKERS}, "work/giver": "wait"}
        say("each worker has a smaller role, and who gives rights has none",
            {k: v for k, v in states.items() if k.startswith("work/")} == want, states)  # fmt: skip
        say(
            "the parts of the cluster are judged",
            all(states.get(x) in ("ready", "small", "wide") for x in PARTS),
            r["notDetermined"],
        )

        run(KUBECTL, "apply", "-f", str(out / "1-new-rights.yaml"))
        run("/bin/sh", str(out / "2-take-away.sh"))
        time.sleep(3)
        since = datetime.now(UTC)
        restart_parts()
        work.round()
        time.sleep(4)
        no = refused(log(), since)
        say("everything does its work with the smaller rights, and nothing was refused", not no, no[:20])
        # Asked again, by the log since then: what it wrote is what they use.
        again = [x for x in log() if datetime.fromisoformat(
            json.loads(x)["requestReceivedTimestamp"].replace("Z", "+00:00")) >= since]  # fmt: skip
        _, r = judge(home, again)
        left = {x["account"]: (x["state"], x["unused"][:5]) for x in r["accounts"] if x["account"].startswith("work/")}
        say("asked again, it takes nothing away from the workers",
            {k for k, v in left.items() if v[0] not in ("small", "wide")} == {"work/giver"}, left)  # fmt: skip
        gone = {
            "work/reporter": ("get", "secrets", "-A"), "work/applier": ("create", "deployments.apps", "-n", "work"),
            "work/scraper": ("list", "secrets", "-A"), "work/runner": ("get", "secrets", "-n", "work"),
            "work/proxy": ("impersonate", "groups/system:masters"),
        }  # fmt: skip
        for who, words in gone.items():
            say(f"{who} may not {' '.join(words)} any more", not may(who, *words))
        alice = run(KUBECTL, "auth", "can-i", "create", "deployments.apps", "-n", "work", "--as=alice", check=False)
        say("who shared a binding keeps it", alice.strip() == "yes", alice)
        run(KUBECTL, "auth", "reconcile", "-f", str(out / "3-way-back.yaml"))
        time.sleep(2)
        for who, words in gone.items():
            say(f"{who} may {' '.join(words)} again after the way back", may(who, *words))
    finally:
        with contextlib.suppress(Exception):
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
