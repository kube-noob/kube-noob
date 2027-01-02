"""What `kube-noob findings` makes of reports that the tools themselves wrote (G733).

Usage (in CI, with Docker, trivy, grype, kubescape and kyverno on the PATH): python scripts/findings_real_test.py

Two releases of one image are scanned by Trivy and by Grype, one after the other. What is new, fixed and still there is
worked out here from the reports with a few lines that share no code with kube-noob, and the two have to agree. Then
Kubescape's SARIF and Kyverno's PolicyReports of a manifest, before and after it is mended, have to close what was
mended and nothing else, and an empty report nothing at all.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

Obj = dict[str, Any]
OLD, NEW = "public.ecr.aws/docker/library/redis:7.2.3-alpine", "public.ecr.aws/docker/library/redis:7.4.1-alpine"
POD = """apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: registry.example.com/web:1
        securityContext: {privileged: %s, allowPrivilegeEscalation: %s}
"""
POLICY = """apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata: {name: no-privileged}
spec:
  validationActions: [Audit]
  matchConstraints:
    resourceRules:
    - {apiGroups: [apps], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [deployments]}
  validations:
  - message: no privileged containers
    expression: "object.spec.template.spec.containers.all(c, !(c.?securityContext.?privileged.orValue(false)))"
"""


def run(*args: str, ok: tuple[int, ...] = (0,)) -> str:
    done = subprocess.run(args, capture_output=True, text=True, timeout=900, check=False)
    if done.returncode not in ok:
        raise SystemExit(
            f"::error title=findings setup::{' '.join(args)[:160]}: {done.returncode} {done.stderr[-500:]}"
        )
    return done.stdout


def findings(store: Path, *args: str) -> Obj:
    said = run(sys.executable, "-m", "kube_noob", "findings", "-s", str(store), *args, "--format", "json", ok=(0, 1, 5))
    out: Obj = json.loads(said)
    return out


def by_hand(trivy: Path, grype: Path) -> dict[str, set[tuple[str, str]]]:
    """(package, CVE) of each scanner, from its own fields."""
    t = json.loads(trivy.read_text())
    g = json.loads(grype.read_text())
    return {
        "trivy": {(v["PkgName"], v["VulnerabilityID"]) for r in t["Results"] for v in r.get("Vulnerabilities") or []},
        "grype": {(m["artifact"]["name"], m["vulnerability"]["id"]) for m in g["matches"]},
    }


def images(tmp: Path) -> list[str]:
    bad, told = [], []
    store = tmp / "images.json"
    for n, image in enumerate((OLD, NEW)):
        t, g = tmp / f"t{n}.json", tmp / f"g{n}.json"
        run("trivy", "image", "--quiet", "--scanners", "vuln", "-f", "json", "-o", str(t), image)
        g.write_text(run("grype", "--quiet", "--by-cve", "-o", "json", image))
        told.append(by_hand(t, g))
        last = findings(store, "-r", str(t), "-r", str(g))
    for tool in ("trivy", "grype"):
        was, now = told[0][tool], told[1][tool]
        rows = [x for x in last["findings"] if tool in x["tools"]]
        still = {(x["package"].partition("/")[2], x["id"]) for x in rows if x["state"] == "open"}
        if still != now:
            bad.append(f"{tool}: open here {sorted(still - now)[:5]}, in its report {sorted(now - still)[:5]}")
        print(f"{tool}: {len(was)} then, {len(now)} now, {len(was - now)} no longer")
    both = {t: told[0][t] - told[1][t] for t in told[0]}
    gone = {(x["package"].partition("/")[2], x["id"]) for x in last["findings"] if x["state"] == "fixed"}
    want = (both["trivy"] | both["grype"]) - told[1]["trivy"] - told[1]["grype"]
    if gone != want or not gone:
        bad.append(f"fixed: {len(gone)} here, {len(want)} by hand; {sorted(gone ^ want)[:6]}")
    if last["closedNothing"] or last["notRead"]:
        bad.append(f"not whole: {last['closedNothing']} {last['notRead']}")
    print(f"::notice title=findings over two releases::{len(gone)} fixed, {last['counts']['open']} open, as by hand")
    return bad


def manifests(tmp: Path) -> list[str]:
    bad = []
    store = tmp / "manifests.json"
    (tmp / "policy.yaml").write_text(POLICY)
    for n, (high, up) in enumerate((("true", "true"), ("false", "false"))):
        pod = tmp / "web.yaml"
        pod.write_text(POD % (high, up))
        sarif, report = tmp / f"k{n}.sarif", tmp / f"p{n}.yaml"
        run("kubescape", "scan", str(pod), "--format", "sarif", "--output", str(sarif), "--keep-local", ok=(0, 1))
        said = run("kyverno", "apply", str(tmp / "policy.yaml"), "--resource", str(pod), "--policy-report", ok=(0, 1))
        report.write_text(said[said.index("apiVersion:") :] if "apiVersion:" in said else said)
        last = findings(store, "-r", f"web={sarif}", "-r", f"web={report}", "--fail-on", "never")
        print(json.dumps({k: last[k] for k in ("counts", "closedNothing", "undetermined", "notRead")}))
    fixed = {(x["tools"][0], x["id"]) for x in last["findings"] if x["state"] == "fixed"}
    print("fixed:", sorted(fixed))
    print("not sure:", sorted({(x["id"], y) for x in last["findings"] for y in x.get("unsure", [])}))
    if {i for t, i in fixed if t == "kubescape"} != {"C-0016", "C-0057"}:
        bad.append(
            f"allowPrivilegeEscalation (C-0016) and privileged (C-0057) were mended, and fixed is {sorted(fixed)}"
        )
    if ("kyverno", "no-privileged") not in {(t, i.partition("/")[0]) for t, i in fixed}:
        bad.append(f"Kyverno says that the policy passes, and it is not fixed here: {sorted(fixed)}")
    if not [x for x in last["findings"] if x["state"] == "open"]:
        bad.append("nothing is open, and the container still has no limits")
    (tmp / "empty.sarif").write_text(
        json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "kubescape"}}, "results": []}]})
    )
    before = last["counts"]["open"]
    after = findings(store, "-r", f"web={tmp / 'empty.sarif'}", "--fail-on", "never")
    if after["counts"]["open"] != before or not after["closedNothing"]:
        bad.append(f"an empty report closed something: {after['counts']}")
    return bad


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        bad = [*images(Path(tmp)), *manifests(Path(tmp))]
    for b in bad:
        print(f"::error title=findings::{b}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
