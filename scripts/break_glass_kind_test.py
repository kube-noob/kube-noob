#!/usr/bin/env python3
"""Hold the policy of `kube-noob rhacs break-glass` to a real API server: does break-glass end by itself (G742)?

The policy reads the time from what the API server writes into an object, which no documentation promises. So each case
is tried: set without a ticket, without an end, too long, by somebody else, used while it lasts, and used after it. Then
the controllers have to go on with the workload, and a change without the annotation has to go through.

Usage: python scripts/break_glass_kind_test.py --out break-glass.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from quota_kind_test import kubectl

Obj = dict[str, Any]
NS = "kn-glass"
IMAGE = "registry.k8s.io/pause"
KEY, UNTIL = "admission.stackrox.io/break-glass", "kube-noob.com/break-glass-until"
ADMINS = "kubeadm:cluster-admins"  # the group of kind's own kubeconfig
SAID: dict[str, str] = {}
WRONG: list[str] = []


def at(seconds: float) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def tried(title: str, want: str, *args: str, stdin: str | None = None) -> None:
    """``want`` is a part of the refusal, or "" for what has to go through."""
    p = subprocess.run(["kubectl", *args], capture_output=True, text=True, input=stdin, timeout=60, check=False)  # noqa: S607
    said = " ".join(p.stderr.split())[-400:]
    ok = (p.returncode == 0) if not want else (p.returncode != 0 and want in said)
    SAID[title] = "let through" if p.returncode == 0 else said
    if not ok:
        WRONG.append(f"{title}: wanted {want or 'let through'}, got {SAID[title]}")


def web(name: str = "web", tag: str = "3.9", kind: str = "Deployment", **notes: str) -> str:
    labels = {"app": name}
    box = {"name": "c", "image": f"{IMAGE}:{tag}", "env": [{"name": "A", "value": "1"}, {"name": "B", "value": "2"}]}
    spec: Obj = {"selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels},
                 "spec": {"terminationGracePeriodSeconds": 1, "containers": [box]}}}  # fmt: skip
    if kind != "DaemonSet":
        spec["replicas"] = 1
    if kind == "StatefulSet":
        spec["serviceName"] = name
    meta = {"name": name, "namespace": NS, "annotations": notes}
    return json.dumps({"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": spec})


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    kubectl("create", "namespace", NS)
    kubectl("create", "rolebinding", "dev", "-n", NS, "--clusterrole=edit", "--group=devs")
    write = ["rhacs", "break-glass", "--ticket", "^INC-[0-9]+$", "--hours", "8", "--group", ADMINS]
    made = subprocess.run([sys.executable, "-m", "kube_noob", *write], capture_output=True, text=True, check=True)
    kubectl("apply", "-f", "-", stdin=made.stdout)
    for _ in range(60):  # a policy is asked a moment after it is stored
        probe = subprocess.run(["kubectl", "apply", "--dry-run=server", "-f", "-"], input=web(**{KEY: "x"}),  # noqa: S607
                               capture_output=True, text=True, check=False)  # fmt: skip
        if probe.returncode:
            break
        time.sleep(1)
    policy = json.loads(kubectl("get", "validatingadmissionpolicy", "kube-noob-break-glass", "-o", "json"))
    warnings = ((policy.get("status") or {}).get("typeChecking") or {}).get("expressionWarnings") or []
    good = {KEY: "INC-7", UNTIL: at(3600)}
    apply = ("apply", "-f", "-")
    tried("a workload without it", "", *apply, stdin=web())
    tried("no ticket", "needs a ticket", *apply, stdin=web(**{**good, KEY: "because"}))
    tried("no end", "needs an end", *apply, stdin=web(**{KEY: "INC-7"}))
    tried("a date that is none", "denied request", *apply, stdin=web("new", **{**good, UNTIL: "2027-02-30T09:00:00Z"}))
    tried("too long, in a change", "8 hours at most", *apply, stdin=web(**{**good, UNTIL: at(9 * 3600)}))
    tried("too long, in a new one", "8 hours at most", *apply, stdin=web("new", **{**good, UNTIL: at(9 * 3600)}))
    tried("over, in a new one", "is over", *apply, stdin=web("new", **{**good, UNTIL: at(-5)}))
    for n in range(5):  # as fast as it goes, which is often within one second
        tried(f"made and set at once, {n}", "", *apply, stdin=web(f"fast{n}"))
        tried(f"set at once, {n}", "", *apply, stdin=web(f"fast{n}", **good))
    dev = ("--as=dev", "--as-group=devs", "--as-group=system:authenticated")
    tried("by somebody else", f"is for {ADMINS}", *apply, *dev, stdin=web(**good))
    for kind in ("StatefulSet", "DaemonSet"):
        tried(f"a new {kind}", "", *apply, stdin=web(kind.lower(), kind=kind, **good))
    soon = {KEY: "INC-7", UNTIL: at(45)}
    began = time.monotonic()
    tried("with a ticket and an end", "", *apply, stdin=web(**soon))
    time.sleep(1.5)  # two changes by one program in the same second have the same time
    tried("a change under it", "", *apply, stdin=web(tag="3.10", **soon))
    tried("a change under it by somebody else", "", "set", "image", "deploy/web", f"c={IMAGE}:3.9", "-n", NS, *dev)
    tried("longer, by somebody else", f"is for {ADMINS}", "annotate", "deploy/web", "-n", NS, "--overwrite",
          f"{UNTIL}={at(1800)}", *dev)  # fmt: skip
    kubectl("rollout", "status", "deploy/web", "-n", NS, "--timeout=120s")
    time.sleep(max(0.0, 50 - (time.monotonic() - began)))
    remove = ("patch", "deploy/web", "-n", NS, "--type=json", "-p")
    first = '[{"op":"remove","path":"/spec/template/spec/containers/0/env/1"}]'
    tried("after it: another image", "is over", "set", "image", "deploy/web", f"c={IMAGE}:3.10", "-n", NS)
    tried("after it: apply", "is over", *apply, stdin=web(tag="3.10", **soon))
    tried("after it: server-side apply", "is over", "apply", "--server-side", "--force-conflicts", "-f", "-",
          stdin=web(tag="3.10", **soon))  # fmt: skip
    tried("after it: a restart", "is over", "rollout", "restart", "deploy/web", "-n", NS)
    tried("after it: a field is taken away", "break-glass", *remove, first)
    tried("after it: scaled", "", "scale", "deploy/web", "--replicas=2", "-n", NS)
    try:  # the controllers write to a ReplicaSet that has the annotations too
        kubectl("wait", "deploy/web", "-n", NS, "--for=jsonpath={.status.readyReplicas}=2", "--timeout=90s")
        SAID["after it: the controllers go on"] = "let through"
    except RuntimeError as exc:
        WRONG.append(f"after it: the controllers do not go on: {exc}")
    tried("after it: without it", "", *apply, stdin=web(tag="3.10"))
    tried("after it: set again", "", *apply, stdin=web(tag="3.10", **{KEY: "INC-8", UNTIL: at(3)}))
    time.sleep(6)
    tried("after it: deleted", "", "delete", "deploy/web", "-n", NS, "--cascade=foreground", "--timeout=60s")
    WRONG.extend(f"type check: {w['fieldRef']}: {w['warning'][:300]}" for w in warnings if "apps/v1" in w["warning"])
    Path(a.out).write_text(json.dumps({"said": SAID, "typeChecking": warnings}, indent=1) + "\n")
    print(json.dumps(SAID, indent=1))
    print(json.dumps(warnings, indent=1)[:6000])
    for w in WRONG:
        print(f"::error title=break-glass::{w}")
    print(f"::notice title=break-glass::{len(SAID)} cases, {len(WRONG)} not as said")
    return 1 if WRONG else 0


if __name__ == "__main__":
    raise SystemExit(main())
