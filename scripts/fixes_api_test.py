"""Hold `kube-noob posture fixes` to a real API server (G725).

For each pair of a manifest and a Kubescape report of it: the objects are applied, read back, and every fix that is
rehearsed is sent to the API server as a server-side dry run. Where this says that the API server refuses a fix, it has
to, and where it does not say so, the API server has to take it. The fix that is told to need a second one is also sent
alone, and has to be refused then.

Needs kubectl and a cluster that can be thrown away. The API server alone is enough (kube-apiserver and etcd, as envtest
gives them out). Usage: fixes_api_test.py DIRECTORY KUBECTL [ARGUMENT ...], where DIRECTORY holds NAME.yaml, NAME.json.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from kube_noob import fixes
from kube_noob.yamlio import dump_documents, load_documents

Obj = dict[str, Any]
KUBECTL = sys.argv[2:]
REFUSES = "the API server refuses it"


def kubectl(*args: str, body: str | None = None) -> tuple[int, str]:
    r = subprocess.run([*KUBECTL, *args], input=body, capture_output=True, text=True, timeout=120, check=False)
    return r.returncode, (r.stdout + r.stderr).strip()


def objects(text: str) -> list[Obj]:
    return [d.data for d in load_documents(text) if isinstance(d.data, dict) and d.data.get("kind")]


def put(docs: list[Obj]) -> list[Obj]:
    """The objects in the cluster, read back as it has them."""
    spaces = sorted({str(d["metadata"]["namespace"]) for d in docs if d.get("metadata", {}).get("namespace")})
    for s in spaces:
        kubectl("create", "namespace", s)
    back = []
    for d in docs:
        if d["kind"] in {"CustomResourceDefinition", "APIService"} or d["kind"].endswith("WebhookConfiguration"):
            continue  # nothing answers behind them here
        code, said = kubectl("apply", "--server-side", "--force-conflicts", "-o", "json", "-f", "-", body=json.dumps(d))
        if code == 0:
            back.append(json.loads(said))
    for space in [*spaces, "default"]:
        back.append(json.loads(kubectl("get", "namespace", space, "-o", "json")[1]))
    return [*{(d["kind"], d["metadata"].get("namespace"), d["metadata"]["name"]): d for d in back}.values()]


def alive(docs: list[Obj]) -> list[Obj]:
    """The pods that controllers would have made, and a node. No controller runs here."""
    out: list[Obj] = [
        {
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {"name": "n1", "labels": {"kubernetes.io/os": "linux"}},
            "spec": {},
            "status": {"allocatable": {"cpu": "64", "memory": "256Gi", "pods": "500"}},
        }
    ]
    for d in docs:
        if d["kind"] not in {"Deployment", "StatefulSet", "DaemonSet"}:
            continue
        ns, name, template = d["metadata"]["namespace"], d["metadata"]["name"], d["spec"]["template"]
        owner = {
            "apiVersion": "apps/v1",
            "kind": d["kind"],
            "name": name,
            "uid": d["metadata"]["uid"],
            "controller": True,
        }
        meta = {"namespace": ns, "labels": template["metadata"]["labels"]}
        if d["kind"] == "Deployment":
            out.append(
                {
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "metadata": {**meta, "name": f"{name}-rs", "uid": f"{name}-rs", "ownerReferences": [owner]},
                    "spec": {
                        "replicas": d["spec"].get("replicas", 1),
                        "selector": d["spec"]["selector"],
                        "template": template,
                    },
                }
            )
            owner = {**owner, "kind": "ReplicaSet", "name": f"{name}-rs", "uid": f"{name}-rs"}
        # Admission gives each pod its token, unless it is told not to.
        token = {"name": "kube-api-access", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}
        at = {"name": "kube-api-access", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True}
        spec = {**template["spec"], "nodeName": "n1"}
        if spec.get("automountServiceAccountToken") is not False:
            spec["volumes"] = [*spec.get("volumes", []), token]
            spec["containers"] = [{**c, "volumeMounts": [*c.get("volumeMounts", []), at]} for c in spec["containers"]]
        for i in range(1 if d["kind"] == "DaemonSet" else d["spec"].get("replicas", 1)):
            out.append(
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {**meta, "name": f"{name}-{i}", "ownerReferences": [owner]},
                    "spec": spec,
                    "status": {
                        "phase": "Running",
                        "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [
                            {"name": c["name"], "ready": True, "restartCount": 0}
                            for c in template["spec"]["containers"]
                        ],
                    },
                }
            )
    return out


def main() -> int:
    wrong: list[str] = []
    asked = refused = 0
    table = []
    for manifest in sorted(Path(sys.argv[1]).glob("*.yaml")):
        scan = manifest.with_suffix(".json")
        if not scan.exists():
            continue
        here = put(objects(manifest.read_text(encoding="utf-8")))
        files = dump_documents([*here, *alive(here)])
        said, canaries = fixes.report(scan.read_text(encoding="utf-8"), files, complete=True)
        Path(sys.argv[1], f"{manifest.stem}.said").write_text(fixes.text(said), encoding="utf-8")
        table.append((manifest.stem, said["failedControls"], said["listed"], said["fixes"], said["counts"]))
        for o in said["objects"]:
            for f in o["fixes"]:
                if not f["command"]:
                    continue
                words = shlex.split(f["command"])[1:]
                code, answer = kubectl(*words, "--dry-run=server")
                asked, refused = asked + 1, refused + (code != 0)
                ours = any(REFUSES in w for w in f["why"])
                if ours != (code != 0):
                    wrong.append(
                        f"{manifest.stem} {o['object']} {f['field']}: {f['verdict']}, and it says {answer[:300]}"
                    )
            if o["command"]:
                code, answer = kubectl(*shlex.split(o["command"])[1:], "--dry-run=server")
                asked += 1
                if code:
                    wrong.append(f"{manifest.stem} {o['object']}: all that holds together is refused: {answer[:300]}")
        for c in canaries:
            code, answer = kubectl("create", "-o", "json", "-f", "-", body=json.dumps(c))
            asked += 1
            if code:
                wrong.append(f"{manifest.stem} canary {c['metadata']['name']} is refused: {answer[:300]}")
            elif other := fixes._as_written(json.loads(answer), c["spec"]):
                wrong.append(f"{manifest.stem} canary {c['metadata']['name']} comes back with another {other}")
            kubectl("-n", c["metadata"]["namespace"], "delete", "pod", c["metadata"]["name"], "--force")
    for name, failed, listed, different, counts in table:
        print(f"{name}: {failed} failed controls, {listed} changes listed, {different} different: {counts}")
    print(f"{asked} questions to the API server, {refused} refused, {len(wrong)} answers differ")
    print("\n".join(wrong))
    return 1 if wrong or not asked else 0


if __name__ == "__main__":
    sys.exit(main())
