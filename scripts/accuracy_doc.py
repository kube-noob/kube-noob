#!/usr/bin/env python3
"""The accuracy record: what kube-noob predicted on real clusters, and what happened (G614).

CI predicts what a command or a broken webhook will do, does it on a disposable cluster of every supported Kubernetes
version, and compares (scripts/plan_kind_test.py, scripts/drain_kind_test.py, scripts/quota_kind_test.py,
scripts/rehearse_kind_test.py, scripts/webhook_kind_test.py and the others that end the same way).
``--add RUN`` reads the logs of one CI run and appends its results to docs/accuracy-record.json; without it the page
docs/accuracy.md is written from that file, and ``--check`` fails when the two differ.

A miss is never taken out. Repeating the same commands is not new evidence, so the page leads with how many different
predictions there are, and not with how often they were run.

Usage: python scripts/accuracy_doc.py [--check | --add RUN_ID ...]   (--add needs gh and the repository)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RECORD = ROOT / "docs" / "accuracy-record.json"
PAGE = ROOT / "docs" / "accuracy.md"
REPO = "kube-noob/kube-noob"
#: The predictions ran in e2e-kind before they had a job of their own. In next-kubernetes the version stands at the end:
#: one that is out counts here, and a candidate of it does not.
_JOB = re.compile(r"(?:e2e|predict|change)-kind (?:\(.*Kubernetes (?=\d+\.\d+\)\Z)|on v(?=\d+\.\d+\.\d+\Z))(\d+\.\d+)")
_LINE = re.compile(r"^\S+Z (ok  |FAIL) ([a-z][a-z-]+): (.*)$")

#: Every prediction there is, by its case in the scripts, and what it asks in words.
#: tests/test_accuracy_doc.py fails when a script gains a case that is not here.
PLAN = {
    "scale-to-zero": "Scale a Deployment to 0",
    "scale-down": "Scale a Deployment from 3 to 1",
    "scale-statefulset": "Scale a StatefulSet from 2 to 1",
    "delete-one-pod": "Delete one pod of three",
    "delete-last-pod": "Delete the only pod behind a Service: it is down until the new one is ready",
    "scale-up": "Scale a Deployment from 3 to 5",
    "restart-deployment": "Restart a Deployment: its Service answers throughout",
    "restart-statefulset": "Restart a StatefulSet of 2: its Service answers throughout",
    "delete-deployment": "Delete a Deployment",
    "delete-statefulset": "Delete a StatefulSet with volumes",
    "delete-service": "Delete a Service",
    "delete-namespace": "Delete a namespace",
}
DRAIN = {
    "drain-fits": "The evicted pod has another node to go to",
    "drain-anti-affinity": "Three replicas that must be apart, on three nodes: one waits",
    "drain-spread": "Three replicas spread over three nodes: one waits, since the drained node still counts",
    "drain-spread-honor": "The same with `nodeTaintsPolicy: Honor`: none waits",
    "drain-node-selector": "A pod tied to the node: it waits and its Service goes dark",
    "drain-taints": "Every other node has a taint the pod does not tolerate",
    "drain-no-cpu": "No other node has enough CPU left",
    "drain-copies": "Four pods and room for two of them",
    "drain-local-volume": "A StatefulSet whose volume lives on the node",
    "drain-budget": "A disruption budget used up by a pod that waits: the drain hangs",
}
QUOTA = {
    "quota-scale-fits": "Scale from 3 to 5 with room for 5",
    "quota-scale-short": "The same with room for 4: one is never made",
    "quota-scale-cpu": "The same with CPU left for one more",
    "quota-scale-other-scope": "A full quota that does not count these pods",
    "quota-scale-claims": "A StatefulSet, and a quota on volume claims with room for one more",
    "quota-restart-stuck": "Restart a Deployment under a full quota: nothing is replaced",
    "quota-restart-fits": "The same with room for one more pod",
    "quota-restart-one-down": "A full quota, and one pod may be down: the restart gets through",
    "quota-restart-over": "The same over the quota: one pod is lost and the restart stops",
    "quota-restart-recreate": "A Deployment that recreates, over the quota: one of three comes back",
    "quota-restart-demands": "A quota that demands a limit the pods do not have: none comes back",
    "quota-restart-limit-range": "The same with a LimitRange that gives one: all come back",
    "quota-restart-replicasets": "No room for one more ReplicaSet",
    "quota-restart-statefulset": "Restart a StatefulSet over its quota: the last pod is lost",
    "quota-restart-statefulset-full": "Restart a StatefulSet under a full quota: it gets through",
    "quota-delete-fits": "Delete a pod under a full quota: it comes back",
    "quota-delete-over": "Delete a pod over the quota: it does not",
    "quota-cut": "Cut a quota, then lose a pod",
}
EDIT = {
    "edit-nothing": "Apply the file that is applied already",
    "edit-image": "Apply another image",
    "edit-set-image": "`kubectl set image`",
    "edit-image-quota": "Apply another image under a full quota: nothing is replaced",
    "edit-replicas-dropped": "The file no longer names `replicas`: one pod is left",
    "edit-service-selector": "A Service whose selector matches nothing: it goes dark",
    "edit-pod-labels": "Pods with another label: their Service goes dark",
    "edit-port-name": "A container port with another name: its Service goes dark",
    "edit-merge-patch": "A merge patch that takes a container and a port out",
    "edit-strategic-patch": "The same as a strategic patch: both stay",
    "edit-labels-and-selector": "Pods and their Service get another label together: a gap until the first is ready",
    "edit-order": "The containers of a pod in another order: a rollout",
    "edit-written-out": "Defaults written out in the file: no rollout",
    "edit-autoscaler-lower": "An autoscaler with a lower maximum",
    "edit-autoscaler-fights": "A size above the autoscaler's maximum does not last",
}
PATHS = {
    "path-client-forgotten": "A policy that forgets a client whose own settings name the Service",
    "path-all-closed": "A policy with no rule: nobody reaches the Service",
    "path-dns-forgotten": "An egress policy that forgets DNS",
    "path-dns-allowed": "The same with DNS: only other addresses are cut",
    "path-delete-the-allow": "Delete the policy that let a client past a default deny",
    "path-delete-the-only": "Delete the only policy: everything is open",
    "path-one-more": "One more client in a rule: that one gets in and nothing stops",
    "path-other-namespace": "A rule for other namespaces is taken out",
    "path-types-left-out": "Egress rules that the policyTypes of the live policy leave out: nothing changes",
    "path-wrong-port": "A rule with the port of the Service and not of the pod: nobody gets in",
    "path-patch": "A merge patch that replaces the rules",
    "path-peers": "Pods of one workload may no longer reach each other",
    "path-named-port": "A rule with the name of the pod's port: everybody gets in",
    "path-port-range": "A range of ports that ends earlier",
    "path-address": "The same for one address outside the cluster",
    "path-except": "An exception in a range of addresses",
}
ORDERED = {
    "ordered-fix": "Apply a fixed template: the crashing pod never gets it, until it is deleted",
    "ordered-restart": "Restart it: no pod is replaced",
    "ordered-scale-up": "Scale it up: no pod is added",
    "ordered-scale-down": "Scale it down past the crashing pod: that works",
    "ordered-parallel": "The same fix with Parallel: it depends on the Kubernetes version, and plan says so",
}
POD_SECURITY = {
    "pss-label-strict": "Label a namespace with a level its pods do not meet, then lose a pod: it does not come back",
    "pss-label-fits": "The same with pods that meet it: it comes back",
    "pss-restart": "Restart a Deployment the level refuses: nothing is replaced",
    "pss-restart-fits": "The same with pods that meet it",
    "pss-restart-statefulset": "Restart a StatefulSet the level refuses: the last pod is lost",
    "pss-scale": "Scale up a Deployment the level refuses: no pod is added",
    "pss-apply": "Apply a privileged template: nothing is replaced",
    "pss-apply-both": "Apply a stricter level and a template that meets it together",
    "pss-replicaset": "Give a ReplicaSet a template the level refuses, then lose a pod",
    "pss-on-delete": "The same with a StatefulSet that updates OnDelete",
    "pss-job": "Delete a pod of a Job the level refuses: no other takes its place",
    "pss-job-fits": "The same with a Job that meets it",
    "pss-partition": "Scale up a StatefulSet with a partition and a new template the level refuses: no pod is added",
    "pss-new-daemonset": "Apply a new DaemonSet the level refuses: it gets no pod",
}
TAKES_BACK = {
    "back-memory": "Apply a file again after a memory limit was raised by hand: the limit goes back",
    "back-image": "The same after `kubectl set image`",
    "back-probe": "The same after a probe was taken out: it comes back",
    "back-annotation": "The same after an annotation was changed",
    "back-other-field": "Change one line of the file after a scale by hand: the number goes back as well",
    "back-sidecar": "Apply a file again after a container was added: it stays",
    "back-label": "The same after a label was added: it stays",
    "back-nothing": "Apply a file again when nobody changed anything",
}
RIGHTS = {
    "rights-binding": "Delete a binding: the account of a running pod loses exactly these rights",
    "rights-still-held": "The same where another binding gives all of it: nothing is lost",
    "rights-role": "Delete a Role: everybody bound to it loses its rights",
    "rights-edit": "Apply a Role with other rules: some rights go and some come",
    "rights-group": "Delete a binding to a group of ServiceAccounts",
    "rights-one-place-left": "Delete a ClusterRoleBinding: a binding in one namespace still gives some of it",
    "rights-aggregated": "Delete a ClusterRole that another collects by its label",
    "rights-role-ref": "Apply a binding with another role: the API server refuses it",
    "rights-power": "Bind an account to cluster-admin",
    "rights-account": "Delete a ServiceAccount: the token of its running pod ends",
}
CROWD = {
    "crowd-has-room": "A new pod of a higher priority, and room for it: nobody goes",
    "crowd-lower": "A new pod of a lower priority and no room: it waits",
    "crowd-never": "A higher priority whose class never preempts: it waits",
    "crowd-higher": "A higher priority and no room: pods of a lower one are evicted",
    "crowd-default": "No class named, and a default one that is younger than what runs: the same",
    "crowd-apart": "Two pods that must be on two nodes and one node: the second waits, whoever is there",
    "crowd-spread": "Two pods a topology spread keeps apart, and one node: the same",
}
START = {
    "start-too-big": "Apply a size that no node has: nothing is replaced",
    "start-too-big-one-down": "The same when one pod may be down: it is lost",
    "start-no-such-node": "A node selector that no node meets",
    "start-config-missing": "A ConfigMap that is not there",
    "start-key-missing": "A key that its ConfigMap does not have",
    "start-config-optional": "The same ConfigMap, marked optional: a rollout",
    "start-config-there": "A ConfigMap that is there: a rollout",
    "start-volume-missing": "A volume from a ConfigMap that is not there",
    "start-volume-unused": "The same volume, and no container mounts it",
    "start-claim-missing": "A volume claim that is not there",
    "start-account-missing": "A ServiceAccount that is not there",
    "start-class-missing": "A PriorityClass that is not there",
    "start-secret-missing": "A Secret that is not there: plan says that it does not know",
    "start-key-taken-out": "Take a key out of a ConfigMap, then lose a pod that needs it: it does not come back",
    "start-budget": "A budget that wants all of the pods: an eviction is refused",
    "start-root-asked-not-to-be": "Ask a container that runs as root not to: nothing is replaced",
    "start-not-root": "The same for one that does not run as root: a rollout",
    "start-privileged-and-not": "Forbid a privileged container more rights: the API server refuses it",
    "start-claim-class": "A new claim with a StorageClass that is not there: it waits",
}
HOOK = {
    "hook-added": "Add a webhook that fails closed and that nothing answers: pods are refused",
    "hook-added-open": "The same with `Ignore`: pods are let in",
    "hook-closed": "Change it from `Ignore` to `Fail`: pods are refused",
    "hook-deleted": "Delete one that refuses everything because it is down: pods are let in again",
}
REHEARSE = {
    "rehearse-passes": "Three copies with a budget: every node drains and the Service answers throughout",
    "rehearse-apart": "Three copies that must be apart, on three nodes: one waits while each node is away",
    "rehearse-in-turn": "Two copies on one node with a budget: they leave one after the other",
    "rehearse-local-volume": "A StatefulSet whose volume lives on a node: dark until that node is back",
    "rehearse-bare-pod": "A pod that nothing recreates: it is lost",
    "rehearse-budget-full": "One copy, and a budget that wants one: the rollout stops at its node",
    "rehearse-not-ready": "A copy that is not ready uses the budget up: the rollout stops at the other's node",
    "rehearse-unknown-owner": "A budget over pods whose owner has no scale: it lets none go",
}
WEBHOOK = {
    "namespace-label": "A webhook limited by a namespace label",
    "namespace-name": "A webhook limited by a namespace name",
    "object-label": "A webhook limited by an object label",
    "every-resource": "A webhook for every resource",
    "subresources-and-all": "A rule for `pods/*`, which covers pods too",
    "one-subresource": "A rule for one subresource",
    "other-operation": "A webhook for another operation",
    "cluster-scoped": "A cluster-scoped object, whatever the namespace selector",
    "cluster-scope-off": "A rule whose scope leaves cluster-scoped objects out",
    "namespace-object": "A Namespace, matched on its own labels",
    "fails-open": "A webhook that fails open",
    "start-control": "A deleted pod comes back when no webhook is down",
    "start-create": "It does not when creating pods is refused",
    "start-binding": "It does not when binding pods to nodes is refused",
    "start-status": "It does not when reporting pods ready is refused",
}
#: Cases that were run once and are asked another way now. Their misses stay on the page.
RETIRED = {"subresources-only": "A rule for `pods/*`, predicted to leave pods out"}
WORDS = {**PLAN, **DRAIN, **QUOTA, **EDIT, **PATHS, **ORDERED, **POD_SECURITY, **TAKES_BACK, **RIGHTS, **CROWD,
         **START,
         **HOOK, **REHEARSE, **WEBHOOK, **RETIRED}  # fmt: skip
KINDS = (("plan", "`kube-noob plan`: what a command does", PLAN),
         ("drain", "`kube-noob plan 'kubectl drain ...'`: which pods no other node takes", DRAIN),
         ("quota", "`kube-noob plan`: what a ResourceQuota refuses", QUOTA),
         ("edit", "`kube-noob plan`: what `kubectl apply`, `patch` and `set image` do", EDIT),
         ("path", "`kube-noob plan`: which connections a changed NetworkPolicy stops", PATHS),
         ("ordered", "`kube-noob plan`: a StatefulSet with a crashing pod", ORDERED),
         ("pss", "`kube-noob plan`: what Pod Security refuses", POD_SECURITY),
         ("back", "`kube-noob plan`: what `kubectl apply` takes back", TAKES_BACK),
         ("rights", "`kube-noob plan`: who loses and gains access by a change to RBAC", RIGHTS),
         ("crowd", "`kube-noob plan`: whom new pods push out", CROWD),
         ("start", "`kube-noob plan`: new pods that cannot start", START),
         ("hook", "`kube-noob plan`: a webhook that is added, changed or deleted", HOOK),
         ("rehearse", "`kube-noob rehearse`: what an upgrade of every node does", REHEARSE),
         ("webhook", "`kube-noob policy outage`: what a webhook that is down does", WEBHOOK))  # fmt: skip


def _gh(path: str) -> str:
    gh = shutil.which("gh") or "/usr/bin/gh"
    return subprocess.run([gh, "api", path], capture_output=True, text=True, timeout=120, check=True).stdout


def results(log: str) -> dict[str, str]:
    """case -> "" for a match, or what was wrong, from one job's log."""
    out: dict[str, str] = {}
    for line in log.splitlines():
        m = _LINE.match(line)
        if m and m.group(2) in WORDS:
            out[m.group(2)] = "" if m.group(1) == "ok  " else m.group(3)[:400]
    return out


def add(run: str, record: list[dict[str, Any]]) -> int:
    """Append the cluster jobs of one CI run that are not in the record yet. A job that printed no result is said."""
    if not run.isdigit():
        raise SystemExit(f"{run!r} is not a run id")
    info = json.loads(_gh(f"repos/{REPO}/actions/runs/{run}"))
    jobs = json.loads(_gh(f"repos/{REPO}/actions/runs/{run}/jobs?per_page=100"))["jobs"]
    known = {(r["run"], r["kubernetes"]) for r in record}
    new: dict[str, dict[str, Any]] = {}  # one entry for a version, whichever jobs of the run its results come from
    for job in jobs:
        m = _JOB.search(job["name"])
        if m is None or (int(run), m.group(1)) in known:
            continue
        found = results(_gh(f"repos/{REPO}/actions/jobs/{job['id']}/logs"))
        if not found:
            print(f"run {run}, Kubernetes {m.group(1)}: no prediction in its log ({job['conclusion']})")
            continue
        if m.group(1) in new:
            held = new[m.group(1)]
            held["results"] |= found
            held["when"] = max(held["when"], job["completed_at"])
            continue
        new[m.group(1)] = {"run": int(run), "commit": info["head_sha"], "when": job["completed_at"],
                           "kubernetes": m.group(1), "results": found}  # fmt: skip
    record += new.values()
    return len(new)


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


def page(record: list[dict[str, Any]]) -> str:
    rows = sorted(record, key=lambda r: (r["when"], _version(r["kubernetes"])))
    versions = sorted({r["kubernetes"] for r in rows}, key=_version)
    latest: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
    for r in rows:
        for case, wrong in r["results"].items():
            if case in RETIRED:
                continue
            latest[(case, r["kubernetes"])] = (wrong, r)
    held = sum(1 for wrong, _ in latest.values() if not wrong)
    runs = len({r["run"] for r in rows})
    lines = [
        "# How accurate is it? Predictions against real clusters",
        "",
        "<!-- Generated by scripts/accuracy_doc.py from accuracy-record.json; `--check` holds it in CI. -->",
        "",
        "kube-noob says what a command will break before it runs, so it has to be right. CI makes the prediction, "
        "does the thing on a disposable cluster, and compares what is left. A wrong prediction fails the build, and "
        "stays on this page after it is fixed.",
        "",
        f"**{len({c for c, _ in latest})} different predictions**, each on Kubernetes {', '.join(versions)}: "
        f"{held} of {len(latest)} hold today. The record covers {runs} CI runs. Making the same prediction again "
        "guards against a regression; it is not evidence that other commands are predicted right.",
        "",
        "Every week the same predictions are made on the Kubernetes after these, from its first alpha on: "
        f"[the latest runs](https://github.com/{REPO}/actions/workflows/next-kubernetes.yml).",
        "",
    ]
    for _, title, cases in KINDS:
        if not any(c in cases for c, _ in latest):
            continue
        lines += [f"## {title}", "", "| Prediction | " + " | ".join(versions) + " |", "|---|" + "---|" * len(versions)]
        for case, words in cases.items():
            cells = []
            for v in versions:
                got = latest.get((case, v))
                cells.append("not run" if got is None else "right" if not got[0] else "**wrong**")
            lines.append(f"| {words} | " + " | ".join(cells) + " |")
        lines.append("")
    misses = [(r, case, wrong) for r in rows for case, wrong in r["results"].items() if wrong]
    lines += ["## Every miss", ""]
    if misses:
        lines += ["| When | Kubernetes | Prediction | What was wrong | Run |", "|---|---|---|---|---|"]
        for r, case, wrong in misses:
            words = WORDS[case]
            said = wrong.replace("|", "\\|")
            url = f"https://github.com/{REPO}/actions/runs/{r['run']}"
            lines.append(f"| {r['when'][:10]} | {r['kubernetes']} | {words} | {said} | [{r['run']}]({url}) |")
    else:
        lines.append("None so far.")
    lines += [
        "",
        "## What this does not show",
        "",
        "- Each prediction is one small case: a Deployment, a StatefulSet with volumes, two Services, or one webhook. "
        "Your cluster is not that small.",
        "- `helm uninstall` is modelled and tested, and not run on a real cluster yet.",
        "- Clients that reach pods without a Service are not seen. Whether a node takes a pod is predicted for "
        "a drain and for new pods, by the rules of the default scheduler; how many volumes a node may attach is not "
        "read.",
        "",
        "Got one that is wrong? Open an issue with the command and what happened: it becomes a case here.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--add", nargs="+", metavar="RUN_ID")
    a = parser.parse_args()
    record: list[dict[str, Any]] = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else []
    if a.add:
        added = sum(add(run, record) for run in a.add)
        record.sort(key=lambda r: (r["when"], _version(r["kubernetes"])))
        RECORD.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
        print(f"added {added} cluster runs; {len(record)} in the record")
    text = page(record)
    if a.check:
        if not PAGE.exists() or PAGE.read_text(encoding="utf-8") != text:
            print("docs/accuracy.md is stale: run python scripts/accuracy_doc.py", file=sys.stderr)
            return 1
        print("docs/accuracy.md matches the record")
        return 0
    PAGE.write_text(text, encoding="utf-8")
    print(f"wrote {PAGE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
