"""Hold `kube-noob policy images` to a real API server (G698).

Needs kubectl and a cluster that can be thrown away: it writes policies, namespaces and pods. The API server alone is
enough (kube-apiserver and etcd, as envtest gives them out). Usage: image_gate_test.py KUBECTL [ARGUMENT ...]
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

Obj = dict[str, Any]
KUBECTL = sys.argv[1:]
WRONG: list[str] = []
#: A cluster in which one pod runs, whose image has a digest and no scan
RUNS = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "x", "namespace": "shop"},
    "spec": {"containers": [{"name": "c", "image": f"r.example.com/x@sha256:{'f' * 64}"}]},
    "status": {"containerStatuses": [{"name": "c", "imageID": f"r.example.com/x@sha256:{'f' * 64}"}]},
}
BAD, GOOD, NEW, SOON, LATE = (
    f"r.example.com/{n}@sha256:{c * 64}" for n, c in zip(("bad", "good", "new", "soon", "late"), "abcde", strict=True)
)


def kubectl(*args: str, body: Any = None) -> tuple[int, str]:
    text = body if isinstance(body, str) else json.dumps(body) if body is not None else None
    r = subprocess.run([*KUBECTL, *args], input=text, capture_output=True, text=True, timeout=60, check=False)
    return r.returncode, (r.stdout + r.stderr).strip()


def noob(*args: str) -> tuple[int, str]:
    cmd = [sys.executable, "-m", "kube_noob", *args]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    return r.returncode, r.stdout + r.stderr


def trivy(image: str, severity: str) -> Obj:
    holes = [
        {
            "VulnerabilityID": "CVE-2026-1001",
            "PkgName": "a",
            "InstalledVersion": "1",
            "FixedVersion": "2",
            "Severity": severity,
        }
    ]
    result = {"Target": "x", "Class": "lang-pkgs", "Type": "node-pkg", "Packages": [{"Name": "a", "Version": "1"}]}
    made = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "SchemaVersion": 2,
        "ArtifactName": image.partition("@")[0],
        "CreatedAt": made,
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": [image]},
        "Results": [{**result, "Vulnerabilities": holes if severity else []}],
    }


def pod(name: str, *images: str, namespace: str = "shop", **more: Any) -> Obj:
    boxes = [{"name": f"c{i}", "image": x} for i, x in enumerate(images)]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace, **more.pop("meta", {})},
        "spec": {"containers": boxes, **more},
    }


def work(kind: str, name: str, image: str) -> Obj:
    template: Obj = {"metadata": {"labels": {"a": name}}, "spec": {"containers": [{"name": "c", "image": image}]}}
    spec: Obj = {"template": template, "selector": {"matchLabels": {"a": name}}}
    if kind == "CronJob":
        template["spec"]["restartPolicy"] = "Never"
        spec = {"schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": template}}}
    api = "batch/v1" if kind == "CronJob" else "apps/v1"
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name, "namespace": "shop"}, "spec": spec}


def want(what: str, refused: str | None, got: tuple[int, str]) -> None:
    code, text = got
    right = (code == 0) if refused is None else (code != 0 and refused in text)
    print(("right" if right else "WRONG"), what, "" if right else f"-> {code} {text[:600]}")
    if not right:
        WRONG.append(what)


def create(body: Any) -> tuple[int, str]:
    return kubectl("create", "--dry-run=server", "-f", "-", body=body)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        kubectl("create", "namespace", "shop")
        kubectl("create", "namespace", "spared")
        kubectl("delete", "validatingadmissionpolicybinding", "kube-noob-images")
        time.sleep(2)
        old = work("Deployment", "old", BAD)
        kubectl("apply", "-f", "-", body=old)
        kubectl(
            "apply",
            "-f",
            "-",
            body={**pod("old", BAD), "metadata": {"name": "old", "namespace": "shop", "finalizers": ["a.b/c"]}},
        )
        for name, image, severity in (
            ("bad", BAD, "CRITICAL"),
            ("good", GOOD, ""),
            ("soon", SOON, "CRITICAL"),
            ("late", LATE, "CRITICAL"),
        ):
            (t / f"{name}.json").write_text(json.dumps(trivy(image, severity)))
        end = datetime.now(UTC) + timedelta(seconds=25)
        rows = [
            {"image": SOON, "owner": "ann", "ticket": "SEC-1", "until": end.strftime("%Y-%m-%dT%H:%M:%SZ")},
            {"image": LATE, "owner": "bob", "ticket": "SEC-2", "until": (end + timedelta(days=9)).strftime("%Y-%m-%d")},
        ]
        (t / "e.yaml").write_text(json.dumps({"exemptions": rows}))
        (t / "pods.json").write_text(json.dumps(RUNS))
        reports = [x for n in ("bad", "good", "soon", "late") for x in ("-r", str(t / f"{n}.json"))]
        code, text = noob(
            "policy",
            "images",
            *reports,
            "--exemptions",
            str(t / "e.yaml"),
            "--running",
            str(t / "pods.json"),
            "--deny",
            "--exclude-namespace",
            "spared",
            "-o",
            str(t / "gate.yaml"),
        )
        print(f"policy images: exit {code}")
        if not (t / "gate.yaml").exists():
            print(text[-2000:])
            return 1
        want("the policy is taken", None, kubectl("apply", "-f", str(t / "gate.yaml")))
        for _ in range(30):
            if create(pod("probe", BAD))[0]:
                break
            time.sleep(1)
        _, status = kubectl("get", "validatingadmissionpolicy", "kube-noob-images", "-o", "json")
        warned = json.loads(status).get("status", {}).get("typeChecking", {}).get("expressionWarnings")
        print("type warnings:", len(warned or []))
        want("a pod with a refused image", "CVE-2026-1001", create(pod("a", BAD)))
        want("a pod with a good image", None, create(pod("a", GOOD)))
        want("the second of two images", "bad", create(pod("a", GOOD, BAD)))
        want("an init container", "CVE-2026-1001", create(pod("a", GOOD, initContainers=[{"name": "i", "image": BAD}])))
        want(
            "an image volume",
            "CVE-2026-1001",
            create(pod("a", GOOD, volumes=[{"name": "v", "image": {"reference": BAD}}])),
        )
        want("a tag", "no digest", create(pod("a", "nginx:1")))
        want("a tag and a digest", "CVE-2026-1001", create(pod("a", BAD.replace("@", ":v1@"))))
        want("an image nobody scanned", None, create(pod("a", NEW)))
        for kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob"):
            want(f"a {kind}", "CVE-2026-1001", create(work(kind, "w", BAD)))
            want(f"a good {kind}", None, create(work(kind, "w", GOOD)))
        want("a namespace left out", None, create(pod("a", BAD, namespace="spared")))
        want(
            "a forged time",
            None if datetime.now(UTC) < end else "refused",
            create(pod("a", SOON, meta={"creationTimestamp": "2020-01-01T00:00:00Z"})),
        )
        want("an exemption that lasts", None, create(pod("a", LATE)))
        want("a label on what is there", None, kubectl("label", "-n", "shop", "deploy/old", "x=y"))
        want("a scale of what is there", None, kubectl("scale", "-n", "shop", "deploy/old", "--replicas=2"))
        want(
            "the last finalizer of what is there",
            None,
            kubectl("patch", "-n", "shop", "pod/old", "--type=merge", "-p", '{"metadata":{"finalizers":null}}'),
        )
        want(
            "a new refused image in what is there",
            "CVE-2026-1001",
            kubectl("set", "image", "-n", "shop", "pod/old", f"c0={BAD.replace('@', ':v2@')}"),
        )
        kubectl("create", "-f", "-", body=pod("live", GOOD))
        side = {"spec": {"ephemeralContainers": [{"name": "d", "image": BAD, "targetContainerName": "c0"}]}}
        want(
            "an ephemeral container",
            "CVE-2026-1001",
            kubectl("patch", "-n", "shop", "pod/live", "--subresource=ephemeralcontainers", "-p", json.dumps(side)),
        )
        time.sleep(max(0.0, (end - datetime.now(UTC)).total_seconds()) + 2)
        want("the same exemption after its end", "2026" if end.year == 2026 else str(end.year), create(pod("a", SOON)))
        want(
            "and with a forged time",
            "refused",
            create(pod("a", SOON, meta={"creationTimestamp": "2020-01-01T00:00:00Z"})),
        )
        blank = {"metadata": {"managedFields": [{}]}, "spec": {"containers": [{"name": "c0", "image": LATE}]}}
        want(
            "a change that hides the time",
            None,
            kubectl("patch", "-n", "shop", "pod/live", "-p", json.dumps({"spec": blank["spec"]})),
        )
        blank["spec"]["containers"][0]["image"] = SOON
        want(
            "a change to what is over, with the time hidden",
            "refused",
            kubectl("patch", "-n", "shop", "pod/live", "-p", json.dumps(blank)),
        )
        noob(
            "policy",
            "images",
            "-r",
            str(t / "good.json"),
            "--running",
            str(t / "pods.json"),
            "--deny",
            "--only-scanned",
            "-o",
            str(t / "gate.yaml"),
        )
        want("the strict policy is taken", None, kubectl("apply", "-f", str(t / "gate.yaml")))
        for _ in range(30):
            if create(pod("probe", NEW))[0]:
                break
            time.sleep(1)
        want("strict: an image nobody scanned", "no scan is known", create(pod("a", NEW)))
        want("strict: a scanned one", None, create(pod("a", GOOD)))
        kubectl("delete", "-n", "kube-noob", "configmap", "kube-noob-images")
        time.sleep(4)
        want("no list at all", "", create(pod("a", GOOD)) if create(pod("a", GOOD))[0] else (0, "it was let through"))
    print(f"{len(WRONG)} wrong" if WRONG else "all right")
    return 1 if WRONG else 0


if __name__ == "__main__":
    raise SystemExit(main())
