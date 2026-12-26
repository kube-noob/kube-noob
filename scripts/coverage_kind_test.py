#!/usr/bin/env python3
"""Hold `kube-noob vuln coverage` (G651) and `vuln affected` (G670) to real pods and real scans.

It runs a few public images on a kind cluster, scans some of them with Trivy and Grype by the digest the pods report,
and asks which are covered. What it says of each image must be what was done with it. Then it asks for the holes that
the scanners found, one by one, and for packages, which the running containers are asked for as well.

Usage: python scripts/coverage_kind_test.py   (needs kubectl with a cluster, trivy and grype)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from kube_noob.vuln import affected, coverage, reports
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
SPACE, ECR = "kn-coverage", "public.ecr.aws/docker/library"
#: name -> (the image, who scans it, what the command has to say). None is one that kind puts on its nodes itself: those
#: have a digest that no registry knows.
CASES = {
    "by-trivy": (f"{ECR}/node:24-alpine", "trivy", "covered"),
    "by-grype": (f"{ECR}/python:3.12-alpine", "grype", "covered"),
    "by-nobody": (f"{ECR}/redis:7.2-alpine", "", "never"),
    "ended": (f"{ECR}/debian:10-slim", "trivy", "ended"),
    "empty": ("registry.k8s.io/pause:3.8", "trivy", "blind"),
    "by-tag": (f"{ECR}/nginx:1.27-alpine", "tag", "open"),
}


def run(*words: str, stdin: str | None = None) -> str:
    tool = shutil.which(words[0]) or words[0]
    p = subprocess.run([tool, *words[1:]], capture_output=True, text=True, timeout=400, check=False, input=stdin)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(words)[:200]}: {p.stderr.strip()[-800:]}")
    return p.stdout


def pod(name: str, image: str) -> Obj:
    box: Obj = {"name": "c", "image": image}
    if name != "empty":
        box["command"] = ["sleep", "3600"]
    meta = {"name": name, "namespace": SPACE}
    spec = {"terminationGracePeriodSeconds": 0, "containers": [box]}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


def scan(who: str, image: str, digest: str) -> Any:
    name = f"{image.rpartition(':')[0]}@{digest}"
    if who == "grype":
        return json.loads(run("grype", "-q", "-o", "json", name))
    told = json.loads(run("trivy", "image", "-q", "--scanners", "vuln", "-f", "json", image if who == "tag" else name))
    if who == "tag":  # as an older release wrote it
        told["Metadata"].pop("RepoDigests", None)
    return told


def listed(text: str) -> set[str]:
    """Every CVE in a scanner's JSON where it names what it found, read without kube-noob."""
    doc = json.loads(text)
    out = {str(v["VulnerabilityID"]) for r in doc.get("Results") or [] for v in r.get("Vulnerabilities") or []}
    for m in doc.get("matches") or []:
        out |= {str(x["id"]) for x in (m["vulnerability"], *(m.get("relatedVulnerabilities") or []))}
    return {x for x in out if x.startswith("CVE-")}


def holes(files: Any, held: Any, texts: dict[str, str]) -> list[str]:
    """What `vuln affected` says of a hole and of a package, image by image."""
    problems = []
    truth = {name: listed(texts[name]) for name in ("by-trivy", "by-grype", "ended", "empty")}
    asked = sorted(set().union(*truth.values()))
    for cve in [*asked[:: max(1, len(asked) // 60)], "CVE-1999-0001"]:
        r = affected.report(files, held, affected.Asked(cve, affected.since("2020-01-01"), unfiltered=True))
        yes = {w.partition("[")[0].rpartition("/")[2] for f in r["findings"] for w in f["containers"]}
        unknown = {w.partition("[")[0].rpartition("/")[2] for x in r["notDetermined"] for w in x["containers"]}
        want = {name for name, ids in truth.items() if cve in ids}
        # Scanned and not listed is a no for two of them; the other images nobody can answer for.
        open_ = set(CASES) - want - {"by-trivy", "by-grype"}
        if yes != want or unknown != open_:
            problems.append(f"{cve}: yes {sorted(yes)} and not {sorted(want)}, open {sorted(unknown)}")
    print(f"ok   {len(asked)} holes in the reports, asked for up to 61 of them")
    there = {x.split(" ")[0]: x.split(" ")[1] for x in run(
        "kubectl", "-n", SPACE, "exec", "by-trivy", "--", "sh", "-c",
        "sed -n 's/^P://p;s/^V://p' /lib/apk/db/installed | paste -d' ' - -",
    ).splitlines()}  # fmt: skip
    only = [(n, d) for n, d in held if n == "by-trivy"]
    for name in [*sorted(there), "no-such-package"]:
        r = affected.report(files, only, affected.Asked(package=name))
        got = [p for f in r["findings"] for p in f["packages"]]
        if name in there and not any(p.startswith(f"{name} {there[name]}") for p in got):
            problems.append(f"{name} {there[name]} is in the container, and the answer is {got}")
        if name not in there and got:
            problems.append(f"{name}: {got}")
    print(f"ok   {len(there)} packages of a running container")
    if not asked or len(there) < 5:
        problems.append("nothing to ask for")
    return problems


def main() -> int:
    run("kubectl", "create", "namespace", SPACE)
    pods = [pod(name, image) for name, (image, _, _) in CASES.items()]
    run("kubectl", "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": pods}))
    run("kubectl", "-n", SPACE, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=300s")
    export = run("kubectl", "get", "pods,nodes", "-n", SPACE, "-o", "json")
    told = {p["metadata"]["name"]: p["status"]["containerStatuses"][0]["imageID"]
            for p in json.loads(export)["items"] if p["kind"] == "Pod"}  # fmt: skip
    home, held = Path(tempfile.mkdtemp(prefix="coverage-")), []
    texts = {}
    for name, (image, who, _) in CASES.items():
        if who:
            text = json.dumps(scan(who, image, told[name].rpartition("@")[2]))
            (home / f"{name}.json").write_text(text, encoding="utf-8")
            texts[name] = text
            held.append((name, reports.parse(text, name, 200)))
    files = [("export.json", load_documents(export))]
    problems = []

    def ask(now: datetime | None = None) -> dict[str, str]:
        out = {}
        for name in CASES:
            one = [(n, [d for d in docs if (d.data.get("metadata") or {}).get("name") == name or
                        d.data.get("kind") == "Node"]) for n, docs in files]  # fmt: skip
            counts = coverage.report(one, held, now=now)["counts"]
            out[name] = ",".join(k for k, n in counts.items() if n)
        return out

    got = ask()
    for name, (image, _, want) in CASES.items():
        print(f"{'ok  ' if got[name] == want else 'FAIL'} {name} ({image}): {got[name]}")
        if got[name] != want:
            problems.append(f"{name}: {got[name]} and not {want}")
    later = ask(datetime.now(UTC) + timedelta(days=30))
    for name in ("by-trivy", "by-grype"):
        if later[name] != "old":
            problems.append(f"{name} in a month: {later[name]} and not old")
    whole = coverage.report(files, held)
    if whole["images"] != len(CASES):
        problems.append(f"{whole['images']} images and not {len(CASES)}")
    print(coverage.text(whole))
    problems += holes(files, held, texts)
    for p in problems:
        print(f"::error title=vuln coverage and affected::{p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
