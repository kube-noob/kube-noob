#!/usr/bin/env python3
"""Measure what `kube-noob posture contain` costs as its input grows, to set its budgets from evidence (G524).

    python scripts/bench_contain.py generate --shape realistic --objects 20000 --out /tmp/bundle.yaml
    python scripts/bench_contain.py run --shape realistic --sizes 1000 5000 10000 20000 --runs 3
    python scripts/bench_contain.py run --shape fanout --sizes 20000 --runs 3 --json

Every bundle is synthetic and deterministic: the same shape and size give the same bytes on every machine, so two
measurements differ by the machine and the code, never by the input. Each is written the way `kube-noob collect`
writes a cluster export -- one `kind: List` per kind, as `kubectl get -A -o yaml` prints it.

Shapes:

    realistic   an OpenShift-like cluster: namespaces of Deployments with their ReplicaSets and running Pods (status
                included), ServiceAccounts (the three every project gets), Services, NetworkPolicies, Roles and
                RoleBindings, and the cluster-wide fan-out -- ClusterRoles (some aggregated), ClusterRoleBindings and
                Nodes -- at about the proportions of a real export
    huge        eight objects near the byte cap (four ConfigMaps of large data, four Deployments of many containers
                and environment variables); the size argument is ignored
    tiny        that many minimal ServiceAccounts, and one Deployment so there is a workload to judge
    fanout      deep RBAC fan-out: one workload's ServiceAccount bound by half the objects, each binding to a Role of
                its own (the other half)
    namespaces  a third Namespaces, a third NetworkPolicies (one per namespace), a third Pods (one per namespace)

`run` times the real command line in a child process, `posture contain -f <bundle> --format json` with the object,
byte and time budgets at their ceilings, so a measurement is never cut short by the budget it is measuring. Wall time is
the child's; peak memory is the child's own maximum resident set from `os.wait4` (Linux reports KiB, macOS bytes).
The bundle is generated in a process of its own, because the child of a large process inherits that process's peak
on Linux, so neither includes this script. Standard library and PyYAML only. Linux and macOS.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
SHAPES = ("realistic", "huge", "tiny", "fanout", "namespaces")
_Dumper: Any = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
DIGEST = "sha256:" + "ab" * 32


def _meta(name: str, ns: str | None = None, **extra: Any) -> dict[str, Any]:
    m: dict[str, Any] = {"name": name}
    if ns is not None:
        m["namespace"] = ns
    m["uid"] = f"{zlib.crc32(f'{ns}/{name}'.encode()):012d}-0000-4000-8000-000000000000"
    m["resourceVersion"] = "1"
    m["creationTimestamp"] = "2026-12-01T00:00:00Z"
    m.update(extra)
    return m


def _container(app: str, i: int = 0, env: int = 3) -> dict[str, Any]:
    return {
        "name": f"{app}-{i}" if i else app,
        "image": f"quay.io/example/{app}@{DIGEST}",
        "ports": [{"containerPort": 8080, "protocol": "TCP"}],
        "env": [{"name": f"VAR_{k}", "value": f"value-{k}"} for k in range(env)],
        "resources": {"limits": {"cpu": "500m", "memory": "256Mi"}, "requests": {"cpu": "100m", "memory": "128Mi"}},
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "runAsNonRoot": True,
            "readOnlyRootFilesystem": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "volumeMounts": [
            {"name": "kube-api-access", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True}
        ],
    }


def _pod_spec(app: str, sa: str, containers: int = 1, env: int = 3) -> dict[str, Any]:
    return {
        "serviceAccountName": sa,
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [_container(app, i, env) for i in range(containers)],
        "volumes": [
            {
                "name": "kube-api-access",
                "projected": {
                    "sources": [
                        {"serviceAccountToken": {"expirationSeconds": 3607, "path": "token"}},
                        {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                    ]
                },
            }
        ],
    }


def _owner(kind: str, name: str) -> list[dict[str, Any]]:
    return [{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": "0", "controller": True}]


def _app(ns: str, app: str, sa: str, node: str, n: int) -> dict[str, list[dict[str, Any]]]:
    labels = {"app": app}
    template = {"metadata": {"labels": labels}, "spec": _pod_spec(app, sa)}
    dep = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": _meta(app, ns, labels=labels),
        "spec": {"replicas": 2, "selector": {"matchLabels": labels}, "template": template},
    }
    out: dict[str, list[dict[str, Any]]] = {"Deployment": [dep], "ReplicaSet": [], "Pod": [], "Service": []}
    for r, hashed in enumerate(("5d8f7c9b6", "7b9c6d5f8")):
        rs_labels = {**labels, "pod-template-hash": hashed}
        out["ReplicaSet"].append(
            {
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": _meta(f"{app}-{hashed}", ns, labels=rs_labels, ownerReferences=_owner("Deployment", app)),
                "spec": {
                    "replicas": 2 if r else 0,
                    "selector": {"matchLabels": rs_labels},
                    "template": {"metadata": {"labels": rs_labels}, "spec": _pod_spec(app, sa)},
                },
            }
        )
    for p in range(2):
        hashed = "7b9c6d5f8"
        out["Pod"].append(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": _meta(
                    f"{app}-{hashed}-{p:05d}",
                    ns,
                    labels={**labels, "pod-template-hash": hashed},
                    annotations={"openshift.io/scc": "restricted-v2"},
                    ownerReferences=_owner("ReplicaSet", f"{app}-{hashed}"),
                ),
                "spec": {**_pod_spec(app, sa), "nodeName": node},
                "status": {
                    "phase": "Running",
                    "hostIP": f"10.0.{n % 250}.{p + 1}",
                    "podIP": f"10.128.{n % 250}.{(p + 2) % 250}",
                    "containerStatuses": [
                        {
                            "name": app,
                            "image": f"quay.io/example/{app}@{DIGEST}",
                            "imageID": f"quay.io/example/{app}@{DIGEST}",
                            "ready": True,
                            "restartCount": 0,
                            "state": {"running": {"startedAt": "2026-12-01T00:00:00Z"}},
                        }
                    ],
                },
            }
        )
    out["Service"].append(
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": _meta(app, ns),
            "spec": {"selector": labels, "ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}]},
        }
    )
    return out


def _sa(name: str, ns: str) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta(name, ns)}


def _binding(kind: str, name: str, ns: str | None, role_kind: str, role: str, sa: str, sa_ns: str) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": kind,
        "metadata": _meta(name, ns),
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
        "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": sa_ns}],
    }


_RULE_SETS = (
    [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}],
    [{"apiGroups": ["apps"], "resources": ["deployments", "replicasets"], "verbs": ["get", "list", "watch"]}],
    [{"apiGroups": [""], "resources": ["pods", "pods/log"], "verbs": ["get", "list"]}],
    [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}],
    [{"apiGroups": ["route.openshift.io"], "resources": ["routes"], "verbs": ["get", "list", "watch"]}],
)


def _role(kind: str, name: str, ns: str | None, i: int) -> dict[str, Any]:
    role: dict[str, Any] = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": kind,
        "metadata": _meta(name, ns),
        "rules": _RULE_SETS[i % len(_RULE_SETS)],
    }
    if kind == "ClusterRole" and i % 10 == 0:
        role["metadata"]["labels"] = {"rbac.authorization.k8s.io/aggregate-to-view": "true"}
    return role


def _node(i: int) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": _meta(f"worker-{i}", labels={"node-role.kubernetes.io/worker": "", "kubernetes.io/arch": "amd64"}),
        "status": {"addresses": [{"type": "InternalIP", "address": f"10.0.{i // 250}.{i % 250 + 1}"}]},
    }


def _netpols(ns: str) -> list[dict[str, Any]]:
    base = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy"}
    return [
        {
            **base,
            "metadata": _meta("default-deny", ns),
            "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
        },
        {
            **base,
            "metadata": _meta("allow-same-namespace", ns),
            "spec": {"podSelector": {}, "ingress": [{"from": [{"podSelector": {}}]}], "policyTypes": ["Ingress"]},
        },
    ]


def _ns(name: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": _meta(name, labels={"pod-security.kubernetes.io/enforce": "restricted"}),
    }


def realistic(n: int) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}

    def add(kind: str, objs: list[dict[str, Any]]) -> None:
        out.setdefault(kind, []).extend(objs)

    per_ns = 47  # 1 Namespace, 5 apps of 7, 2 NetworkPolicies, 1 Role, 2 RoleBindings, 3+3 OpenShift defaults
    nodes = 6 + n // 1000
    namespaces = max(1, int(n * 0.88) // per_ns)
    for i in range(namespaces):
        ns = f"project-{i:05d}"
        add("Namespace", [_ns(ns)])
        add("ServiceAccount", [_sa(s, ns) for s in ("default", "builder", "deployer")])
        add(
            "RoleBinding",
            [
                _binding("RoleBinding", rb, ns, "ClusterRole", role, sa, ns)
                for rb, role, sa in (
                    ("system:image-pullers", "system:image-puller", "default"),
                    ("system:image-builders", "system:image-builder", "builder"),
                    ("system:deployers", "system:deployer", "deployer"),
                )
            ],
        )
        for a in range(5):
            app = f"app-{a}"
            add("ServiceAccount", [_sa(app, ns)])
            for kind, objs in _app(ns, app, app, f"worker-{(i + a) % nodes}", i).items():
                add(kind, objs)
        add("NetworkPolicy", _netpols(ns))
        add("Role", [_role("Role", "app-reader", ns, i)])
        add(
            "RoleBinding",
            [_binding("RoleBinding", f"app-reader-{a}", ns, "Role", "app-reader", f"app-{a}", ns) for a in range(2)],
        )
    add("Node", [_node(i) for i in range(nodes)])
    used = sum(len(v) for v in out.values())
    rest = max(0, n - used)
    crbs = rest // 3
    add(
        "ClusterRoleBinding",
        [
            _binding(
                "ClusterRoleBinding", f"crb-{i:05d}", None, "ClusterRole", f"cr-{i:05d}", "default", "project-00000"
            )
            for i in range(crbs)
        ],
    )
    add("ClusterRole", [_role("ClusterRole", f"cr-{i:05d}", None, i) for i in range(rest - crbs)])
    return out


def huge(_: int) -> dict[str, list[dict[str, Any]]]:
    blob = "x" * 3_000_000
    cms = [
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": _meta(f"big-{i}", "big"), "data": {"blob": blob}}
        for i in range(4)
    ]
    deps = []
    for i in range(4):
        app = f"wide-{i}"
        labels = {"app": app}
        deps.append(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": _meta(app, "big", labels=labels),
                "spec": {
                    "selector": {"matchLabels": labels},
                    "template": {"metadata": {"labels": labels}, "spec": _pod_spec(app, "default", 40, 150)},
                },
            }
        )
    return {"ConfigMap": cms, "Deployment": deps}


def _one_workload(sa: str, ns: str = "victim") -> dict[str, list[dict[str, Any]]]:
    return _app(ns, "target", sa, "worker-0", 0)


def tiny(n: int) -> dict[str, list[dict[str, Any]]]:
    out = _one_workload("target")
    used = sum(len(v) for v in out.values())
    out["ServiceAccount"] = [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": f"s{i}", "namespace": "victim"}}
        for i in range(n - used)
    ]
    return out


def fanout(n: int) -> dict[str, list[dict[str, Any]]]:
    out = _one_workload("target")
    out["ServiceAccount"] = [_sa("target", "victim")]
    pairs = (n - sum(len(v) for v in out.values())) // 2
    out["Role"] = [_role("Role", f"r{i:05d}", "victim", i) for i in range(pairs)]
    out["RoleBinding"] = [
        _binding("RoleBinding", f"rb{i:05d}", "victim", "Role", f"r{i:05d}", "target", "victim") for i in range(pairs)
    ]
    return out


def namespaces(n: int) -> dict[str, list[dict[str, Any]]]:
    third = n // 3
    out: dict[str, list[dict[str, Any]]] = {"Namespace": [], "NetworkPolicy": [], "Pod": []}
    for i in range(third):
        ns = f"ns-{i:05d}"
        out["Namespace"].append(_ns(ns))
        out["NetworkPolicy"].append(_netpols(ns)[0])
        pod = _app(ns, "solo", "default", f"worker-{i % 8}", i)["Pod"][0]
        pod["metadata"].pop("ownerReferences")
        out["Pod"].append(pod)
    return out


def bundle(shape: str, n: int) -> str:
    kinds = {"realistic": realistic, "huge": huge, "tiny": tiny, "fanout": fanout, "namespaces": namespaces}[shape](n)
    docs = [
        {"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": ""}, "items": items}
        for _, items in sorted(kinds.items())
        if items
    ]
    return yaml.dump_all(docs, Dumper=_Dumper, sort_keys=False, default_flow_style=False)


def objects_in(shape: str, n: int) -> int:
    kinds = {"realistic": realistic, "huge": huge, "tiny": tiny, "fanout": fanout, "namespaces": namespaces}[shape](n)
    return sum(len(v) for v in kinds.values())


def _peak_bytes(ru_maxrss: int) -> int:
    return ru_maxrss if sys.platform == "darwin" else ru_maxrss * 1024


#: For --lift-byte-cap: the command line, with the byte cap raised in that child process only. A measurement of what
#: a bundle over 16,000,000 bytes WOULD cost, to inform the cap; never how kube-noob runs.
_LIFTED = (
    "import sys; from kube_noob.containment import budget; budget.MAX_BYTES_CEILING = 10**9; "
    "from kube_noob.cli import main; sys.exit(main(sys.argv[1:]))"
)
#: `--max-bytes` at its ceiling (``budget.MAX_BYTES_CEILING``, G528; a test holds the two equal), as the object and
#: time budgets are at theirs.
MAX_BYTES = 256_000_000


def measure(
    path: Path, *, lift_byte_cap: bool = False, seconds: int = 3600, flags: tuple[str, ...] = ()
) -> dict[str, Any]:
    """One run of the real command line on ``path``: wall seconds, the child's own peak RSS, and its exit code.
    ``flags``: "fix" adds `--fix FILE`, "receipt" adds `--receipt FILE`, each a new file beside the bundle."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "KUBE_NOOB_WEB_ENABLED": "false"}
    cmd = [
        sys.executable,
        *(["-c", _LIFTED] if lift_byte_cap else ["-m", "kube_noob"]),
        "posture",
        "contain",
        "-f",
        str(path),
        "--format",
        "json",
        "--max-objects",
        "50000",
        "--max-bytes",
        str(10**9 if lift_byte_cap else MAX_BYTES),
        "--time-budget",
        str(seconds),
    ]
    for flag in flags:
        written = path.parent / f"{flag}.out"
        written.unlink(missing_ok=True)
        cmd += [f"--{flag}", str(written)]
    with tempfile.TemporaryFile() as err:
        started = time.monotonic()
        child = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, env=env)
        _, status, usage = os.wait4(child.pid, 0)
        wall = time.monotonic() - started
        child.returncode = os.waitstatus_to_exitcode(status)
        err.seek(0)
        stderr = err.read().decode("utf-8", "replace").strip().splitlines()
    return {
        "seconds": round(wall, 2),
        "peakRssBytes": _peak_bytes(usage.ru_maxrss),
        "exitCode": child.returncode,
        "stderr": stderr[-1][:300] if stderr else "",
    }


def _generate(shape: str, size: int, path: Path) -> tuple[int, int]:
    """Write the bundle from a process of its own. Linux carries a process's peak RSS across exec, and a child
    forked from this one starts with this one's pages: generated here, a 20,000-object bundle made the child of a
    refusal that took 0.5 s and 108 MB report 444 MB. Generated elsewhere, this process stays small."""
    args = [sys.executable, __file__, "generate", "--shape", shape, "--objects", str(size), "--out", str(path)]
    done = subprocess.run(args, capture_output=True, text=True, check=True)
    return int(done.stderr.split(": ", 1)[1].split(" objects", 1)[0]), path.stat().st_size


def summary(
    shape: str, objects: int, size: int, results: list[dict[str, Any]], flags: tuple[str, ...], *, lifted: bool
) -> dict[str, Any]:
    """One row of ``bench/contain.json``: what was measured, and the median and maximum of the runs."""
    secs = [r["seconds"] for r in results]
    rss = [r["peakRssBytes"] / 1e6 for r in results]
    refused = sorted(
        {r["stderr"].split(" budget exceeded")[0].rsplit(": ", 1)[-1] for r in results if r["exitCode"] == 4}
    )
    return {
        "shape": shape,
        "objects": objects,
        "bytes": size,
        "flags": list(flags),
        "byteCapLifted": lifted,
        "runs": len(results),
        "secondsMedian": round(statistics.median(secs), 1),
        "secondsMax": round(max(secs), 1),
        "rssMedianMB": round(statistics.median(rss)),
        "rssMaxMB": round(max(rss)),
        "exitCodes": sorted({r["exitCode"] for r in results}),
        "refusedBy": refused,
        "machine": f"{platform.python_implementation()} {platform.python_version()}, {os.cpu_count()} CPUs",
    }


def record(path: Path, row: dict[str, Any]) -> None:
    """Keep ``row`` in ``path``, replacing a row of the same shape, size, flags and byte cap; rows in a fixed order."""
    rows: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    key = ("shape", "objects", "flags", "byteCapLifted")
    rows = [r for r in rows if tuple(r[k] for k in key) != tuple(row[k] for k in key)] + [row]
    order = {s: i for i, s in enumerate(SHAPES)}
    rows.sort(key=lambda r: (order[r["shape"]], r["flags"], r["byteCapLifted"], r["objects"]))
    path.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("generate", help="write one bundle")
    gen.add_argument("--shape", choices=SHAPES, required=True)
    gen.add_argument("--objects", type=int, required=True)
    gen.add_argument("--out", type=Path, required=True)
    run = sub.add_parser("run", help="generate and measure, one size at a time")
    run.add_argument("--shape", choices=SHAPES, required=True)
    run.add_argument("--sizes", type=int, nargs="+", required=True)
    run.add_argument("--runs", type=int, default=3)
    run.add_argument("--json", action="store_true", help="one JSON object per size instead of a table row")
    run.add_argument(
        "--lift-byte-cap",
        action="store_true",
        help="raise the ceiling of --max-bytes in the measured child only, to see what a larger bundle would cost",
    )
    run.add_argument(
        "--time-budget",
        type=int,
        default=3600,
        help="the child's --time-budget; a size refused for time is run once and no larger size is run",
    )
    run.add_argument("--fix", action="store_true", help="measure with --fix FILE, as a remediation run")
    run.add_argument("--receipt", action="store_true", help="measure with --receipt FILE (with --fix: of the fix)")
    run.add_argument(
        "--record",
        type=Path,
        default=None,
        help="also keep each size's summary in this JSON file (bench/contain.json), replacing the row of the same "
        "shape, size and flags; docs/limits.md's table is generated from it by scripts/doc_numbers.py",
    )
    a = ap.parse_args(argv)
    if a.cmd == "generate":
        a.out.write_text(bundle(a.shape, a.objects), encoding="utf-8")
        print(f"{a.out}: {objects_in(a.shape, a.objects)} objects, {a.out.stat().st_size:,} bytes", file=sys.stderr)
        return 0
    if not a.json:
        print(f"# {platform.python_implementation()} {platform.python_version()}, {os.cpu_count()} CPUs")
        print("| shape | objects | bytes | runs | seconds (median, max) | peak RSS MB (median, max) | exit |")
        print("|---|---|---|---|---|---|---|")
    for size in a.sizes:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / f"{a.shape}-{size}.yaml"
            count, size_bytes = _generate(a.shape, size, path)
            results = []
            flags = tuple(f for f in ("fix", "receipt") if getattr(a, f))
            for _ in range(a.runs):
                results.append(measure(path, lift_byte_cap=a.lift_byte_cap, seconds=a.time_budget, flags=flags))
                if "time budget exceeded" in results[-1]["stderr"]:
                    break
        secs = [r["seconds"] for r in results]
        rss = [r["peakRssBytes"] / 1e6 for r in results]
        codes = sorted({r["exitCode"] for r in results})
        if a.record is not None:
            record(a.record, summary(a.shape, count, size_bytes, results, flags, lifted=a.lift_byte_cap))
        if a.json:
            print(json.dumps({"shape": a.shape, "objects": count, "bytes": size_bytes, "runs": results}))
        else:
            shape = a.shape + (" (byte cap lifted)" if a.lift_byte_cap else "")
            print(
                f"| {shape} | {count:,} | {size_bytes:,} | {a.runs} "
                f"| {statistics.median(secs):.1f}, {max(secs):.1f} "
                f"| {statistics.median(rss):.0f}, {max(rss):.0f} | {', '.join(map(str, codes))} |"
            )
            for r in results:
                if r["exitCode"] not in (0, 1, 5):
                    print(f"  exit {r['exitCode']}: {r['stderr']}", file=sys.stderr)
        sys.stdout.flush()
        if any("time budget exceeded" in r["stderr"] for r in results):
            break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
