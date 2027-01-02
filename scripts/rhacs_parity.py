#!/usr/bin/env python3
"""Hold `rhacs check`, `rhacs runtime` and `rhacs enforce` to the code they stand for (G691, G692).

- `--stackrox ORACLE`: made-up policies and StackRox's own, on made-up workloads, processes and requests, are asked of
  `kube_noob.rhacs_engine` and of StackRox's engine, as `scripts/rhacs_oracle/stackrox` builds it.
- `--stackrox ORACLE --images`: the same for what Central holds of an image, in the workloads and in a build, and for
  files that were touched (G726, G728).
- `--kubernetes ORACLE`: the admission policies that `kube_noob.rhacs_enforce` writes are compiled and asked by the API
  server's own CEL code, as `scripts/rhacs_oracle/kubernetes` builds it, and have to refuse what the policy is
  violated by and nothing else.

`scripts/rhacs_oracle/README.md` says how to build both. What is not determined is counted and never taken for
agreement. `--record FILE` keeps the cases with the answers, for `tests/test_rhacs_parity.py`. Exit 1 when an answer
differs or nothing was compared.

Usage:
  python scripts/rhacs_parity.py --stackrox ./stackrox-oracle --seed 1 --cases 2000
  python scripts/rhacs_parity.py --stackrox ./stackrox-oracle --images --seed 1 --cases 2000
  python scripts/rhacs_parity.py --kubernetes ./kubernetes-oracle --seed 1 --cases 2000
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

from kube_noob import rhacs_enforce as en
from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_image, rhacs_run, vap
from kube_noob import rhacs_objects as ob

R = random.Random()  # noqa: S311
c = R.choice
BUNDLED = rhacs_run.bundled()
NOW = dt.datetime(2026, 12, 31, tzinfo=dt.UTC)
NAMES = ["a", "web", "db", "Side"]
NS = ["default", "prod", "kube-system", "stackrox"]
IMGS = [
    "nginx",
    "nginx:1.2",
    "quay.io/x/y@sha256:" + "a" * 64,
    "docker.io/library/redis:latest",
    "localhost/z",
    "Host/foo:1",
    "reg:5000/a/b:t",
    "BAD IMAGE",
    "a//b",
    "index.docker.io/x",
    "gcr.io/p/q:V1",
    "x@sha256:ab",
    "",
    "registry.access.redhat.com/ubi8/ubi:8",
    "a/b/c",
    "localhost:80/a_b__c---d",
]
WHO = [f"io.stackrox.signatureintegration.{x * 8}-{x * 4}-{x * 4}-{x * 4}-{x * 12}" for x in "ab"]
CAPS = ["ALL", "NET_RAW", "SYS_ADMIN", "all", "sys_admin", "CHOWN", "SYS_ADMIN2", "CAP_SYS_ADMIN"]


def cont(i):
    k = {"name": c(NAMES) + str(i), "image": c(IMGS)}

    def sc():
        s = {}
        for f in ("privileged", "readOnlyRootFilesystem", "allowPrivilegeEscalation"):
            if R.random() < 0.5:
                s[f] = R.random() < 0.5
        if R.random() < 0.6:
            s["capabilities"] = {x: R.sample(CAPS, R.randint(0, 3)) for x in ("add", "drop") if R.random() < 0.7}
        if R.random() < 0.4:
            s["seccompProfile"] = {"type": c(["Unconfined", "RuntimeDefault", "Localhost", "zz"])}
        return s

    if R.random() < 0.7:
        k["securityContext"] = sc()
    if R.random() < 0.6:
        k["env"] = [
            c(
                [
                    {"name": c(["AWS_SECRET", "PATH", "password"]), "value": c(["x", "a\nb", "", "AKIA"])},
                    {"name": "SECRET_K", "valueFrom": {"secretKeyRef": {"name": "s", "key": 'p"w'}}},
                    {"name": "C", "valueFrom": {"configMapKeyRef": {"name": "cm", "key": "k"}}},
                    {"name": "F", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}},
                    {"name": "E", "valueFrom": {}},
                    {"name": "R", "valueFrom": {"resourceFieldRef": {"resource": "limits.cpu", "containerName": "z"}}},
                ]
            )
            for _ in range(R.randint(0, 3))
        ]
    if R.random() < 0.6:
        k["resources"] = {
            x: {
                r: c(v)
                for r, v in (
                    ("cpu", ["100m", "1", "0.5", "0", "2.5", 1, "1e-3", "1500m"]),
                    ("memory", ["64Mi", "1Gi", "0", "100M", "128974848", "1.5Gi", "1m"]),
                )
                if R.random() < 0.7
            }
            for x in ("requests", "limits")
            if R.random() < 0.7
        }
    if R.random() < 0.7:
        k["volumeMounts"] = [
            {
                "name": c(["v0", "v1", "v2", "v3", "nope"]),
                "mountPath": c(["/var/run/docker.sock", "/run/secrets", "/data", "/"]),
                **({"readOnly": R.random() < 0.5} if R.random() < 0.5 else {}),
                **({"mountPropagation": c(["Bidirectional", "HostToContainer", "None"])} if R.random() < 0.3 else {}),
            }
            for _ in range(R.randint(0, 3))
        ]
    if R.random() < 0.6:
        k["ports"] = [
            {
                "containerPort": c([22, 80, 443, 8080]),
                **({"hostPort": c([22, 80, 443, 9000])} if R.random() < 0.3 else {}),
                **({"name": c(["http", "ssh"])} if R.random() < 0.5 else {}),
                **({"protocol": c(["TCP", "UDP", "SCTP"])} if R.random() < 0.4 else {}),
            }
            for _ in range(R.randint(0, 3))
        ]
    for p in ("livenessProbe", "readinessProbe"):
        if R.random() < 0.5:
            k[p] = c([{}, {"exec": {"command": ["x"]}}, {"periodSeconds": 0}, {"periodSeconds": 5}, {"exec": {}}])
    return k


VOLS = [
    {"hostPath": {"path": "/var/run/docker.sock"}},
    {"hostPath": {"path": "/etc"}},
    {"emptyDir": {}},
    {"emptyDir": {"medium": "Memory"}},
    {"secret": {"secretName": "s"}},
    {"configMap": {"name": "cm"}},
    {"persistentVolumeClaim": {"claimName": "p"}},
    {"projected": {"sources": []}},
    {"nfs": {"server": "h", "path": "/x"}},
    {"csi": {"driver": "d"}},
    {},
]


def podspec():
    s = {"containers": [cont(i) for i in range(R.randint(1, 3))]}
    if R.random() < 0.4:
        s["initContainers"] = [cont(i + 10) for i in range(R.randint(1, 2))]
    s["volumes"] = [{"name": f"v{i}", **c(VOLS)} for i in range(4)]
    for f in ("hostNetwork", "hostPID", "hostIPC", "automountServiceAccountToken"):
        if R.random() < 0.3:
            s[f] = R.random() < 0.6
    if R.random() < 0.5:
        s["serviceAccountName"] = c(["sa1", "sa2", "default"])
    if R.random() < 0.2:
        s["runtimeClassName"] = c(["gvisor", "kata"])
    if R.random() < 0.3:
        s["securityContext"] = {"seccompProfile": {"type": c(["Unconfined", "RuntimeDefault"])}}
    return s


LAB = [{"app": "a"}, {"app": "b", "team": "x@example.com"}, {"owner": "me", "email": "a@b.c"}, {}]
API = {
    "Deployment": "apps/v1",
    "DaemonSet": "apps/v1",
    "StatefulSet": "apps/v1",
    "ReplicaSet": "apps/v1",
    "ReplicationController": "v1",
    "Job": "batch/v1",
    "CronJob": "batch/v1",
    "Pod": "v1",
    "DeploymentConfig": "apps.openshift.io/v1",
}


def wl(i):
    kind = c(list(API))
    m = {
        "name": c(NAMES).lower() + str(i),
        "labels": c(LAB),
        "annotations": {**c([{}, {"email": "x@y.z"}, {"admission.stackrox.io/break-glass": "t"}, {"owner": "q"}])},
    }
    if R.random() < 0.7:
        m["namespace"] = c(NS)
    sp = podspec()
    if R.random() < 0.3:
        m["annotations"]["container.apparmor.security.beta.kubernetes.io/" + sp["containers"][0]["name"]] = c(
            ["unconfined", "runtime/default"]
        )
    if R.random() < 0.1:
        m["ownerReferences"] = [
            {
                "apiVersion": c(["apps/v1", "argoproj.io/v1", "serving.knative.dev/v1", "a.b.c/v1"]),
                "kind": c(["ReplicaSet", "Rollout", "Deployment"]),
                "name": "o",
                "uid": "u",
            }
        ]
    t = {"metadata": {"labels": c(LAB)}, "spec": sp}
    o = {"apiVersion": API[kind], "kind": kind, "metadata": m}
    if kind == "Pod":
        o["spec"] = sp
    elif kind == "CronJob":
        o["spec"] = {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": t}}}
    else:
        o["spec"] = {"template": t}
        if kind not in ("DaemonSet", "Job") and R.random() < 0.7:
            o["spec"]["replicas"] = c([0, 1, 3])
        if kind == "DaemonSet" and R.random() < 0.5:
            o["status"] = {"numberAvailable": c([0, 1, 3])}
    return o


def around():
    out = []
    for i in range(R.randint(0, 3)):
        out.append(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": f"s{i}", "namespace": c(NS)},
                "spec": {
                    "type": c(["ClusterIP", "NodePort", "LoadBalancer", "ExternalName"]),
                    "selector": c([{"app": "a"}, {"app": "b"}, {}, {"owner": "me"}]),
                    "ports": [
                        {
                            "name": f"p{j}",
                            "port": c([80, 443, 22]),
                            **({"targetPort": c([80, 22, "http", "ssh", 9999])} if R.random() < 0.7 else {}),
                            **({"nodePort": c([30022, 30080])} if R.random() < 0.4 else {}),
                            **({"protocol": "UDP"} if R.random() < 0.2 else {}),
                        }
                        for j in range(R.randint(1, 2))
                    ],
                },
            }
        )
    for i in range(R.randint(0, 2)):
        out.append(
            {
                "apiVersion": "route.openshift.io/v1",
                "kind": "Route",
                "metadata": {"name": f"r{i}", "namespace": c(NS)},
                "spec": {
                    "to": {"kind": "Service", "name": f"s{R.randint(0, 2)}"},
                    **({"port": {"targetPort": c(["p0", "p1", 80, 443])}} if R.random() < 0.5 else {}),
                },
            }
        )
    for i in range(R.randint(0, 2)):
        sp = {
            "podSelector": c(
                [
                    {},
                    {"matchLabels": {"app": "a"}},
                    {"matchExpressions": [{"key": "app", "operator": c(["In", "NotIn"]), "values": ["a", "c"]}]},
                    {"matchExpressions": [{"key": "owner", "operator": c(["Exists", "DoesNotExist"])}]},
                ]
            )
        }
        if R.random() < 0.5:
            sp["policyTypes"] = R.sample(["Ingress", "Egress"], R.randint(0, 2))
        if R.random() < 0.3:
            sp["egress"] = c([[], [{}]])
        out.append(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": f"n{i}", "namespace": c(NS)},
                "spec": sp,
            }
        )
    for i in range(R.randint(0, 3)):
        k = c(["Role", "ClusterRole"])
        out.append(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": k,
                "metadata": {"name": f"ro{i}", **({"namespace": c(NS)} if k == "Role" else {})},
                "rules": [
                    {
                        "apiGroups": c([[""], ["*"], ["apps"], []]),
                        "resources": c([["*"], ["pods"], ["secrets", "x"]]),
                        "verbs": c(
                            [["*"], ["get"], ["list"], ["watch"], ["create"], ["impersonate"], [], ["get", "delete"]]
                        ),
                    }
                    for _ in range(R.randint(0, 2))
                ],
            }
        )
        k = c(["RoleBinding", "ClusterRoleBinding"])
        out.append(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": k,
                "metadata": {"name": f"b{i}", **({"namespace": c(NS)} if k == "RoleBinding" else {})},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "ClusterRole" if k != "RoleBinding" else c(["Role", "ClusterRole"]),
                    "name": f"ro{R.randint(0, 2)}",
                },
                "subjects": [
                    {
                        "kind": c(["ServiceAccount", "ServiceAccount", "User", "Group"]),
                        "name": c(["sa1", "sa2", "default"]),
                        "namespace": c(NS),
                    }
                ],
            }
        )
    return out


VAL = {
    "Add Capabilities": ["SYS_ADMIN", "net_raw", "CHOWN"],
    "Drop Capabilities": ["ALL", "NET_RAW", "CHOWN", "SYS_ADMIN"],
    "AppArmor Profile": ["unconfined", "runtime/.*", "(?!x)"],
    "Container CPU Limit": ["0", "> 1", ">= 0.5", "0.1", "< 1.5"],
    "Container CPU Request": ["0", "<= 0.1", "0.001"],
    "Container Memory Limit": ["0", "> 64", "<128", "1024"],
    "Container Memory Request": ["0", ">= 122.07", "64"],
    "Container Name": ["web.*", "a0", "!web0", "r/db.*"],
    "Disallowed Annotation": ["email=", "=x@y.z", "owner=q", "nothing"],
    "Environment Variable": [
        "=.*SECRET.*=.*",
        "RAW=password=",
        "SECRET_KEY==",
        "==AKIA",
        "raw=PATH=x",
        "UNKNOWN==",
        "=.*=.*b",
        "FIELD=.*=.*node.*",
        'secret_key==.*p"w.*',
    ],
    "Exposed Node Port": ["22", "> 1000", "<= 443", "30022"],
    "Exposed Port": ["22", "> 100", "80"],
    "Exposed Port Protocol": ["tcp", "UDP", "s"],
    "Image Registry": ["docker.io", "quay.*", "", ".*access.redhat.com"],
    "Image Remote": ["library/.*", "x/y", "a.*"],
    "Image Tag": ["latest", "", "1\\..*", ".+", "v1"],
    "Minimum RBAC Permissions": ["DEFAULT", "elevated_in_namespace", "ELEVATED_CLUSTER_WIDE", "CLUSTER_ADMIN"],
    "Mount Propagation": ["NONE", "HOSTTOCONTAINER", "bidirectional"],
    "Namespace": ["default", "kube-.*|prod", "!default"],
    "Port Exposure Method": ["UNSET", "EXTERNAL", "node", "HOST", "INTERNAL", "ROUTE"],
    "Replicas": ["0", "> 1", "3", "1.5"],
    "Required Annotation": ["email=.*@.*", "owner=.+", "x=y"],
    "Required Label": ["app=a", "team=.+", "owner|app=.*"],
    "Runtime Class": ["gvisor", "k.*", ".*"],
    "Seccomp Profile Type": ["UNCONFINED", "runtime_default", "LOCALHOST"],
    "Service Account": ["sa.*", "default"],
    "Volume Destination": ["/run/.*", "/", ".*docker.*"],
    "Volume Name": ["v0", "v[12]", "nope"],
    "Volume Source": ["/var/run/docker.sock", "", ".*s.*"],
    "Volume Type": ["HostPath", "secret", "unknown", "empty.*"],
    "Process Name": ["ba?sh", "curl|wget", "nc", ".*"],
    "Process Arguments": ["-c", "^x$", "a b", "r/z"],
    "Process Ancestor": ["/bin/bash", ".*java.*"],
    "Process UID": ["0", "> 999", "1000", "abc"],
    "Kubernetes Resource": ["PODS_EXEC", "pods_attach", "PODS_PORTFORWARD"],
    "Kubernetes User Name": ["admin", "sys", "a:b"],
    "Kubernetes User Groups": ["system:masters", "dev", "sys"],
}
AUD = {
    "Kubernetes Resource": ["SECRETS", "configmaps", "CLUSTER_ROLES", "NETWORK_POLICIES"],
    "Kubernetes API Verb": ["GET", "create", "DELETE", "PATCH", "UPDATE"],
    "Kubernetes User Name": ["admin", "sys", "a:b"],
    "Kubernetes User Groups": ["system:masters", "dev"],
    "Kubernetes Resource Name": ["tok", "my-secret", "r/.*pw"],
    "User Agent": ["kubectl", "oc"],
    "Source IP Address": ["10.0.0.1", "::1", "10.0"],
    "Is Impersonated User": ["true", "false"],
}
FL = [k for k, v in eng.CRITERIA.items() if v.valid == eng._BOOL and not v.image and k not in ("Is Impersonated User",)]


def group(f, vals):
    cr = eng.CRITERIA[f]
    n = 1 if not cr.several and R.random() < 0.97 else R.choice([1, 1, 2, 3])
    g = {"fieldName": f, "values": [{"value": c(vals)} for _ in range(n)]}
    if R.random() < 0.5:
        g["booleanOperator"] = c(["OR", "AND"])
    if (cr.negate and R.random() < 0.3) or R.random() < 0.01:
        g["negate"] = True
    return g


DEP = [k for k in VAL if not eng.CRITERIA[k].kinds] + [f for f in FL if not eng.CRITERIA[f].kinds]


def vals(f):
    return ["true", "false", "True"] if f in FL else VAL[f]


def scope():
    s = {}
    if R.random() < 0.7:
        s["namespace"] = c(["default", "kube-.*", "prod|default", ""])
    if R.random() < 0.3:
        s["label"] = {"key": c(["app", "own.*", ""]), "value": c(["a", ".*", ""])}
    return s


def pol(i):
    if R.random() < 0.3:
        p = json.loads(json.dumps(c(BUNDLED)))
        p["disabled"] = False
        return p
    p = {"id": str(i), "name": f"p{i}", "policyVersion": "1.1", "severity": "LOW_SEVERITY", "categories": ["x"]}
    k = c(["deploy", "deploy", "deploy", "process", "kube", "audit", "flow"])
    secs = []
    for j in range(c([1, 1, 2])):
        if k == "audit":
            fs = ["Kubernetes Resource", "Kubernetes API Verb"] + R.sample(
                [x for x in AUD if x not in ("Kubernetes Resource", "Kubernetes API Verb")], R.randint(0, 2)
            )
            gs = [group(f, AUD[f]) for f in fs]
        else:
            fs = R.sample(DEP, R.randint(1, 3) if k == "deploy" else R.randint(0, 2))
            if k == "process":
                fs += R.sample(
                    [
                        "Process Name",
                        "Process Arguments",
                        "Process Ancestor",
                        "Process UID",
                        "Unexpected Process Executed",
                    ],
                    R.randint(1, 2),
                )
            if k == "kube":
                fs += ["Kubernetes Resource"] + R.sample(
                    ["Kubernetes User Name", "Kubernetes User Groups"], R.randint(0, 2)
                )
            if k == "flow":
                fs += ["Unexpected Network Flow Detected"]
            gs = [group(f, vals(f)) for f in fs]
        secs.append({"sectionName": f"s{j}", "policyGroups": gs})
    p["policySections"] = secs
    p["lifecycleStages"] = ["DEPLOY"] if k == "deploy" else ["RUNTIME"]
    if k != "deploy":
        p["eventSource"] = "AUDIT_LOG_EVENT" if k == "audit" else "DEPLOYMENT_EVENT"
    if R.random() < 0.3:
        p["scope"] = [scope() for _ in range(R.randint(1, 2))]
    if R.random() < 0.4:
        p["exclusions"] = [
            c(
                [
                    {
                        "name": "e",
                        "deployment": {
                            "name": c(["web.*", "a0", "", "("]),
                            **({"scope": scope()} if R.random() < 0.6 else {}),
                        },
                    },
                    {"name": "k", "excludeByKind": {"kinds": [c(["JOB", "CRON_JOB"])]}},
                    {"name": "i", "image": {"name": "docker.io"}},
                    {
                        "name": "x",
                        "deployment": {"scope": scope()},
                        "expiration": c(["2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z"]),
                    },
                ]
            )
            for _ in range(R.randint(1, 2))
        ]
    if R.random() < 0.15:
        p["evaluationFilter"] = {"skipContainerTypes": [c(["INIT", "REGULAR"])]}
    return p


def events(world):
    refs = [(x, k["Name"]) for x in world.workloads for k in x.held["Containers"]]
    evs = []
    for _ in range(6 if refs else 0):
        x, k = c(refs)
        t = c(["process", "process", "kube", "flow", "audit"])
        if t == "process":
            nm = c(["bash", "sh", "curl", "NC", "java"])
            s = {
                "name": nm,
                "args": c(["-c x", "x", "a b c", "", "Z"]),
                "uid": c([0, 1000, 999]),
                "execFilePath": "/bin/" + nm,
                "lineageInfo": [
                    {"parentUid": 0, "parentExecFilePath": q}
                    for q in R.sample(["/bin/bash", "/usr/bin/java", "/sbin/init"], R.randint(0, 2))
                ],
            }
            evs.append(
                {"Kind": t, "Deployment": x.ref, "Process": {"containerName": k, "signal": s}, "Odd": R.random() < 0.5}
            )
        elif t == "flow":
            evs.append({"Kind": t, "Deployment": x.ref, "Odd": R.random() < 0.5})
        elif t == "kube":
            evs.append(
                {
                    "Kind": t,
                    "Deployment": x.ref,
                    "Kube": {
                        "apiVerb": "CREATE",
                        "object": {
                            "name": "p",
                            "resource": c(["PODS_EXEC", "PODS_ATTACH", "PODS_PORTFORWARD"]),
                            "namespace": x.namespace,
                        },
                        "user": {
                            "username": c(["admin", "system:admin", "bob"]),
                            "groups": R.sample(["system:masters", "dev", "sys"], R.randint(0, 2)),
                        },
                    },
                }
            )
        else:
            e = {
                "apiVerb": c(["GET", "CREATE", "DELETE", "PATCH", "UPDATE"]),
                "object": {
                    "name": c(["tok", "my-secret", "db-pw"]),
                    "resource": c(["SECRETS", "CONFIGMAPS", "CLUSTER_ROLES", "NETWORK_POLICIES"]),
                    "namespace": c(["default", "prod", ""]),
                },
                "user": {
                    "username": c(["admin", "system:x"]),
                    "groups": R.sample(["system:masters", "dev"], R.randint(0, 2)),
                },
                "sourceIps": R.sample(["10.0.0.1", "::1", "10.0.0.12"], R.randint(0, 2)),
                "userAgent": c(["kubectl/v1", "oc/4", "curl"]),
            }
            if R.random() < 0.4:
                e["impersonatedUser"] = {"username": "z"}
            evs.append({"Kind": t, "Kube": e})
    return evs


def ask(oracle, cases):
    r = subprocess.run(
        [oracle], input="\n".join(json.dumps(x) for x in cases), capture_output=True, text=True, check=True
    )
    lines = r.stdout.splitlines()
    if len(lines) != len(cases):
        raise SystemExit(f"the oracle answered {len(lines)} of {len(cases)}: {r.stderr[-500:]}")
    return lines


def pev(e):
    E = eng.ENUMS
    if e["Kind"] == "process":
        s = e["Process"]["signal"]
        return {
            "Signal": {
                "Name": s["name"],
                "Args": s["args"],
                "Uid": s["uid"],
                "LineageInfo": [{"ParentExecFilePath": z["parentExecFilePath"]} for z in s["lineageInfo"]],
            },
            "BaselineResult": {"NotInBaseline": e["Odd"]},
        }
    k = e["Kube"]
    o = {
        "ApiVerb": E["verb"].index(k["apiVerb"]),
        "Object": {"Name": k["object"]["name"], "Resource": E["resource"].index(k["object"]["resource"])},
        "User": {"Username": k["user"]["username"], "Groups": k["user"]["groups"]},
    }
    if e["Kind"] == "audit":
        o.update(
            {
                "SourceIps": k["sourceIps"],
                "UserAgent": k["userAgent"],
                "ImpersonatedEventResult": {"IsImpersonatedUser": "impersonatedUser" in k},
            }
        )
    return o


def compare_case(case_number, case, res, cnt, bad):
    """One case and StackRox's answers to it, held to the port."""
    w = ob.world(case["Objects"])
    by = {x.ref: x for x in w.workloads}
    for p, o in zip(case["Policies"], res["policies"], strict=False):
        try:
            q = eng.read_policy(p)
            err = ""
        except eng.PolicyRefused as x:
            q = None
            err = str(x)
        if bool(o.get("error")) != bool(err):
            bad.append(("refuse", case_number, o.get("error"), err, p))
            continue
        if q is None:
            cnt["refused"] += 1
            continue
        for ref, a in (o.get("applies") or {}).items() if q.stages != ("BUILD",) else ():
            if ref not in by:
                bad.append(("missing", case_number, ref, None, p))
                continue
            m, _ = eng.applies(q, w.place(by[ref]), NOW)
            cnt[f"applies {m}"] += 1
            if m != a:
                bad.append(("applies", case_number, (ref, a), m, p))
        for ref, a in (o.get("deploy") or {}).items():
            if ref not in by:
                continue
            m = eng.decide(q, by[ref].held, complete=True)
            cnt[f"deploy {a}/{m.word}"] += 1
            if m.word not in (a, "undetermined"):
                bad.append(("deploy", case_number, (ref, a), m, p))
            m2 = eng.decide(q, by[ref].held)
            cnt[f"open {a}/{m2.word}"] += 1
            if m2.word not in (a, "undetermined"):
                bad.append(("open", case_number, (ref, a), m2, p))
        for e, told in zip(case["Events"], o.get("events") or [], strict=False):
            if told == "none":
                continue
            # A process of a container that the workload does not have: StackRox gives an error and no alert
            a = "no" if told.startswith("error: indicator") else told
            if e["Kind"] == "audit":
                ev = pev(e)
                m = eng.decide(q, ev).word
                if (
                    m == "yes"
                    and not eng.applies(q, eng.Place("", e["Kube"]["object"]["namespace"], request=True), NOW)[0]
                ):
                    m = "excluded"
            else:
                h = by[e["Deployment"]].held
                if e["Kind"] == "process":
                    h = ob.with_process(h, e["Process"]["containerName"], pev(e))
                    kd = eng.PROCESS
                elif e["Kind"] == "kube":
                    h = {**h, "KubernetesEvent": pev(e)}
                    kd = eng.KUBE
                else:
                    h = {**h, "NetworkFlow": {"NotInNetworkBaseline": e["Odd"]}}
                    kd = eng.FLOW
                m = eng.decide(q, h, complete=True, kind=kd).word
            cnt["{} {}/{}".format(e["Kind"], a, m)] += 1
            if m not in (a, "undetermined"):
                bad.append((e["Kind"], case_number, a, m, (p, e)))


def stackrox_cases(n):
    out = []
    for _ in range(n):
        objs = [wl(j) for j in range(R.randint(1, 3))] + around()
        out.append({"Policies": [pol(j) for j in range(8)], "Objects": objs, "Events": events(ob.world(objs))})
    return out


def against_stackrox(oracle, n, record):
    cases = stackrox_cases(n)
    cnt = Counter()
    bad = []
    kept = []
    for i, (case, line) in enumerate(zip(cases, ask(oracle, cases), strict=True)):
        res = json.loads(line)
        kept.append({"case": case, "answers": res})
        if "bad" in res:
            cnt["not read"] += 1
        else:
            compare_case(i, case, res, cnt, bad)
    if record:
        keep(record, kept)
    return cnt, bad


# -- images and files


IMG = {
    "CISA KEV": ["true"], "CVE": ["CVE-2026-1", "CVE-2026-.*", "GHSA.*", "r/CVE-.*[12]"],
    "CVSS": [">= 7", "< 5", "0", "9.8", "> 9.8", "7"], "NVD CVSS": [">= 7", "0", "< 7"],
    "Days Since CVE Fix Was Available": ["0", "30", "90"], "Days Since CVE Was Published": ["0", "30", "90"],
    "Days Since CVE Was First Discovered In Image": ["0", "30"],
    "Days Since CVE Was First Discovered In System": ["0", "30"],
    "Disallowed Image Label": ["a=b", "owner=.*", "x="], "Required Image Label": ["owner=.+", "a=b", "x=.*"],
    "Dockerfile Line": ["RUN=.*curl.*", "USER=root", "=.*apk.*", "CMD=.*", "EXPOSE=(22/tcp|\\s+22/tcp)"],
    "EPSS": [">= 50", "< 10", "91", "0", "> 1", "100"], "Fixable": ["true", "false"],
    "Fixed By": [".*", "2.*", "r/.+"],
    "Image Age": ["0", "30", "365"], "Image Scan Age": ["0", "30"],
    "Image Component": ["curl=.*", "=1.*", "openssl=", ".*ssl=3.0", "bash=4.*"],
    "Image OS": ["debian:.*", "alpine:3.19", "", "rhel.*"], "Image Signature Verified By": [WHO[0], WHO[1]],
    "Image User": ["root", "0", "app|root", ""],
    "Severity": [">= IMPORTANT", "LOW", "critical", "< MODERATE", "UNKNOWN"],
    "Unscanned Image": ["true"], "Image Registry": ["docker.io", "quay.*", ""], "Image Tag": ["latest", "1\\..*", ""],
    "Image Remote": ["library/.*", "x/y"],
}  # fmt: skip
FILES = {
    "File Path": ["/etc/passwd", "/etc/*", "/etc/**", "/root/.ssh/**/id_*", "/{etc,root}/**/*.conf", "/**/passwd", "/*",
                  "/etc/[a-p]*", "/etc/ssh/"],
    "File Operation": ["OPEN", "create", "RENAME", "UNLINK", "PERMISSION_CHANGE", "OWNERSHIP_CHANGE", "XATTR_CHANGE"],
}  # fmt: skip
TOUCHED = ["/etc/passwd", "/etc/ssh/sshd_config", "/root/.ssh/id_rsa", "/root/.ssh/a/id_dsa", "/etc/a/b/c.conf",
           "/passwd",
           "/host/etc/passwd", "/etc", "/etc/zoo"]  # fmt: skip
OPERATIONS = {
    "CREATE": "CREATE", "UNLINK": "UNLINK", "RENAME": "RENAME", "PERMISSION_CHANGE": "PERMISSION_CHANGE",
    "OWNERSHIP_CHANGE": "OWNERSHIP_CHANGE", "OPEN": "OPEN", "ACL_CHANGE": "PERMISSION_CHANGE",
    "XATTR_SET": "XATTR_CHANGE", "XATTR_REMOVE": "XATTR_CHANGE",
}  # fmt: skip


def some(o, **of):
    """The object with each of these fields, or without it."""
    return {**o, **{k: c(v) for k, v in of.items() if R.random() < 0.75}}


def ago(now, *days):
    """Times so many days ago, and half a day more: no answer hangs on how long the comparison takes."""
    return [(now - dt.timedelta(days=d + 0.5)).strftime("%Y-%m-%dT%H:%M:%SZ") for d in days]


def central_image(i, now):
    registry, remote, tag = c(["docker.io", "quay.io"]), c(["library/nginx", "x/y"]), c(["latest", "1.2"])
    days = ago(now, 0, 10, 31, 100, 400)
    o = {"id": "sha256:" + f"{i:x}" * 64, "name": {"registry": registry, "remote": remote, "tag": tag,
                                                     "fullName": f"{registry}/{remote}:{tag}"}}  # fmt: skip
    if R.random() < 0.85:
        lines = [{"instruction": w, "value": v} for w, v in R.sample(
            [("RUN", "apk add curl"), ("USER", "root"), ("CMD", '["app"]'), ("EXPOSE", "22/tcp"), ("COPY", "a b"),
             ("RUN", "true"), ("ENV", "A=b")], R.randint(0, 5))]  # fmt: skip
        o["metadata"] = {"v1": some({"layers": lines}, created=days, user=["root", "0", "app", ""],
                                    labels=[{"a": "b"}, {"owner": "me", "x": ""}, {}])}  # fmt: skip
    if R.random() < 0.85:
        parts = []
        for name in R.sample(["curl", "openssl", "bash", "libssl"], R.randint(0, 4)):
            vulns = [some({"cve": c(["CVE-2026-1", "CVE-2026-2", "CVE-2025-9", "GHSA-1"])},
                          cvss=[9.8, 7, 7.5, 3.1, 0], nvdCvss=[9.8, 5], fixedBy=["2.0", "3.0.1", ""],
                          severity=["CRITICAL_VULNERABILITY_SEVERITY", "IMPORTANT_VULNERABILITY_SEVERITY",
                                    "MODERATE_VULNERABILITY_SEVERITY", "LOW_VULNERABILITY_SEVERITY"],
                          epss=[{"epssProbability": x} for x in (0.91, 0.5, 0.05, 0)], cisaKev=[True, False],
                          publishedOn=days, fixAvailableTimestamp=days, firstImageOccurrence=days,
                          firstSystemOccurrence=days, suppressed=[True, False, False, False],
                          state=["OBSERVED", "OBSERVED", "DEFERRED", "FALSE_POSITIVE"])
                     for _ in range(R.randint(0, 3))]  # fmt: skip
            parts.append(
                some({"name": name, "version": c(["1.2", "3.0", "4.4"]), "vulns": vulns}, layerIndex=[0, 1, 2])
            )
        o["scan"] = some({"components": parts}, scanTime=days, operatingSystem=["debian:12", "alpine:3.19", ""])
    if R.random() < 0.6:
        o["signatureVerificationData"] = {"results": [
            {"verifierId": c(WHO), "status": c(["VERIFIED", "VERIFIED", "FAILED_VERIFICATION"]),
             "verifiedImageReferences": R.sample(["docker.io/library/nginx:1.2", "docker.io/library/nginx:latest",
                                                  "quay.io/x/y:1.2"], R.randint(0, 2))}
            for _ in range(R.randint(0, 2))]}  # fmt: skip
    if R.random() < 0.5:
        o["baseImageInfo"] = [
            some({"maxLayerIndex": c([0, 1])}, maxHistoryIndex=[0, 1, 2]) for _ in range(c([1, 1, 2]))
        ]
    return o


def image_policy(i):
    p = {"id": str(i), "name": f"p{i}", "policyVersion": "1.1", "severity": "LOW_SEVERITY", "categories": ["x"]}
    k = c(["deploy", "deploy", "build", "build", "file"])
    sections = []
    for j in range(c([1, 1, 2])):
        if k == "file":
            groups = [group("File Path", FILES["File Path"])]
            groups[0].pop("negate", None)
            if R.random() < 0.6:
                groups.append(group("File Operation", FILES["File Operation"]))
            groups += [
                group(f, VAL[f]) for f in R.sample(["Process Name", "Process Arguments", "Namespace"], R.randint(0, 2))
            ]
        else:
            groups = [group(f, IMG[f]) for f in R.sample(list(IMG), R.randint(1, 3))]
            if k == "deploy" and R.random() < 0.3:
                f = c([x for x in DEP if x not in IMG])
                groups.append(group(f, vals(f)))
        sections.append({"sectionName": f"s{j}", "policyGroups": groups})
    p["policySections"] = sections
    p["lifecycleStages"] = {"file": ["RUNTIME"], "build": ["BUILD"], "deploy": ["DEPLOY"]}[k]
    if k == "file":
        p["eventSource"] = "DEPLOYMENT_EVENT"
    elif R.random() < 0.3:
        p["evaluationFilter"] = {"skipImageLayers": c(["SKIP_BASE", "SKIP_APP"])}
    if k == "build" and R.random() < 0.3:
        p["exclusions"] = [{"name": "i", "image": {"name": c(["docker.io", "quay.io/x", "nginx"])},
                            **c([{}, {"expiration": "2020-01-01T00:00:00Z"}])}]  # fmt: skip
    return p


def file_events(world):
    refs = [(x, k["Name"]) for x in world.workloads for k in x.held["Containers"]]
    out = []
    for _ in range(6 if refs else 0):
        x, k = c(refs)
        name = c(["bash", "sh", "curl", "java"])
        said = c(list(OPERATIONS))
        file = {"file": some({"effectivePath": c(TOUCHED)}, actualPath=TOUCHED), "operation": said,
                "process": {"containerName": k, "signal": {"name": name, "args": c(["-c x", "x", ""]), "uid": 0,
                                                           "execFilePath": "/bin/" + name}}}  # fmt: skip
        if said == "RENAME":
            file["moved"] = some({"effectivePath": c(TOUCHED)}, actualPath=TOUCHED)
        out.append({"Kind": "file", "Deployment": x.ref, "File": file})
    return out


def image_cases(n, now):
    out = []
    for _ in range(n):
        objs = [wl(j) for j in range(R.randint(1, 2))]
        out.append({"Policies": [image_policy(j) for j in range(8)], "Objects": objs,
                    "Events": file_events(ob.world(objs)),
                    "Images": [central_image(j, now) for j in range(R.randint(1, 3))]})  # fmt: skip
    return out


def touched(e):
    f = e["File"]
    signal = f["process"]["signal"]
    paths = [f.get(w, {}).get(k) for w in ("file", "moved") for k in ("effectivePath", "actualPath")]
    return {"FilePath": {"Path": [x for x in paths if x]}, "Operation": {"Operation": OPERATIONS[f["operation"]]},
            "Process": {"Signal": {"Name": signal["name"], "Args": signal["args"], "Uid": signal["uid"],
                                   "LineageInfo": []}}}  # fmt: skip


def compare_images(case_number, case, res, cnt, bad, now):
    """One case with images and files, and StackRox's answers to it, held to the port."""
    facts = [rhacs_image.read(json.dumps(i), "image", now) for i in case["Images"]]
    w = ob.world(case["Objects"])
    for x in w.workloads:
        for k in x.held["Containers"]:
            named = {"Id": k["Image"]["Id"], "Name": k["Image"]["Name"]}
            k["Image"] = rhacs_image.of(facts[sum(k["Name"].encode()) % len(facts)], named)
    by = {x.ref: x for x in w.workloads}
    for p, o in zip(case["Policies"], res["policies"], strict=True):
        try:
            q = eng.read_policy(p)
        except eng.PolicyRefused as x:
            cnt["refused"] += 1
            if not o.get("error"):
                bad.append(("refuse", case_number, "", str(x), p))
            continue
        if o.get("error"):
            bad.append(("refuse", case_number, o["error"], "", p))
            continue
        rows = [("image in a workload", a, eng.decide(q, by[ref].held, complete=True).word)
                for ref, a in (o.get("deploy") or {}).items() if ref in by]  # fmt: skip
        for i, a in enumerate(o.get("build") or []):
            got = rhacs_run.images(rhacs_run.read_policies([p]), [facts[i]], now)["summary"]
            m = next(k for k in ("excluded", "violated", "undetermined", "passed") if got[k] or k == "passed")
            word = {"excluded": "excluded", "violated": "yes", "passed": "no"}.get(m, m)
            # A policy that leaves the image out is not asked about it
            rows.append(("build", "excluded" if word == "excluded" and a == "no" else a, word))
        for e, a in zip(case["Events"], o.get("events") or [], strict=True):
            if a != "none":
                held = {**by[e["Deployment"]].held, "FileAccess": touched(e)}
                rows.append(("file", a, eng.decide(q, held, complete=True, kind=eng.FILE).word))
        for kind, said, m in rows:
            # It matched, and then StackRox could not put it into words: no alert, and no answer of its engine either
            a = "yes" if said.startswith("error: violation printer") else said
            cnt[f"{kind} {said[:30]}/{m}"] += 1
            if m not in (a, "undetermined"):
                bad.append((kind, case_number, a, m, (p, case["Images"] if kind != "file" else case["Events"])))


def images_against_stackrox(oracle, n, record):
    now = dt.datetime.now(dt.UTC)
    cases = image_cases(n, now)
    cnt, bad, kept = Counter(), [], []
    for i, (case, line) in enumerate(zip(cases, ask(oracle, cases), strict=True)):
        res = json.loads(line)
        kept.append({"case": case, "answers": res, "now": now.isoformat()})
        if "bad" in res:
            cnt["not read"] += 1
        else:
            compare_images(i, case, res, cnt, bad, now)
    if record:
        keep(record, kept)
    return cnt, bad


CARRIED = (
    set(en._POD)
    | set(en._POD_TEXT)
    | set(en._CONTAINER)
    | en._VOLUME
    | set(en._MAPS)
    | set(en._SET)
    | set(en._AMOUNTS)
    | set(en._IMAGES)
    | {"Add Capabilities", "Container Name", "Drop Capabilities", "Environment Variable", "Seccomp Profile Type"}
    | {"AppArmor Profile"}
)
ASKED = ("Kubernetes Resource", "Kubernetes User Name", "Kubernetes User Groups")
OPTIONS = {"exec": "PodExecOptions", "attach": "PodAttachOptions", "portforward": "PodPortForwardOptions"}


def admission_policy(n):
    """A policy that can be carried over, or None."""
    p = pol(n)
    if "RUNTIME" in p["lifecycleStages"]:
        for x in p["policySections"]:
            x["policyGroups"] = [g for g in x["policyGroups"] if g["fieldName"] in ASKED]
        if any(all(g["fieldName"] != ASKED[0] for g in x["policyGroups"]) for x in p["policySections"]):
            return None
    elif any(g["fieldName"] not in CARRIED for x in p["policySections"] for g in x["policyGroups"]):
        return None
    for x in p.get("scope") or []:
        x.pop("cluster", None)
        x.pop("clusterLabel", None)
    try:
        return p, en.compile_policy(eng.read_policy(p), action="Deny", now=NOW)
    except (eng.PolicyRefused, en.CannotCarry):
        return None


def request_for(p):
    """A request, and what the engine says of it: (the row an oracle takes, the request, violated)."""
    q = eng.read_policy(p)
    o = wl(0)
    o["metadata"].pop("ownerReferences", None)
    ns = o["metadata"].setdefault("namespace", "default")
    for k in vap_containers(o):
        k["volumeMounts"] = [m for m in k.get("volumeMounts", []) if m["name"] != "nope"]
    space = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": ns, "labels": {"env": c(["prod", "dev"]), "kubernetes.io/metadata.name": ns}},
    }
    w = ob.world([o, space])
    if not w.workloads:
        return None
    x = w.workloads[0]
    if "RUNTIME" in q.stages:
        sub = c(list(OPTIONS))
        user = {
            "username": c(["admin", "system:admin", "bob", "ADMIN2"]),
            "groups": R.sample(["system:masters", "dev", "sys"], R.randint(0, 2)),
        }
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-1", "namespace": ns}}
        req = vap.Request(
            {"apiVersion": "v1", "kind": OPTIONS[sub]},
            operation="CONNECT",
            subresource=sub,
            namespace=space,
            user=user,
            parent=pod,
        )
        ev = {
            "ApiVerb": 1,
            "Object": {"Name": "web-1", "Resource": eng.ENUMS["resource"].index("PODS_" + sub.upper())},
            "User": {"Username": user["username"], "Groups": user["groups"]},
        }
        word = eng.decide(q, {**x.held, "KubernetesEvent": ev}, complete=True, kind=eng.KUBE).word
        about = eng.applies(q, eng.Place("", ns, None, None, w.spaces[ns]), NOW)[0]
        name = "web-1"
    else:
        req = vap.Request(o, namespace=space, user={"username": "bob"})
        name = o["metadata"]["name"]
        word = eng.decide(q, x.held, complete=True).word
        about = eng.applies(q, w.place(x), NOW)[0]
    if about is None or word == eng.UNKNOWN:
        return None
    row = {
        "Object": req.object,
        "Namespace": space,
        "Sub": req.subresource,
        "Operation": req.operation,
        "User": req.user,
        "Name": name,
    }
    return row, req, bool(about and word == eng.YES)


def vap_containers(o):
    s = o["spec"]
    if o["kind"] == "CronJob":
        s = s["jobTemplate"]["spec"]
    if o["kind"] != "Pod":
        s = s["template"]["spec"]
    return [*s.get("initContainers", []), *s["containers"]]


def refuses(line):
    """Whether the API server's code refused: its answers are the validation, the conditions and the cost."""
    words = line.split()
    if words[0] not in ("true", "false") or any(x != "true" for x in words[1:-1]):
        raise ValueError(line[:300])
    return words[0] == "false"


def against_kubernetes(oracle, n, record):
    rows = []
    cnt = Counter()
    bad = []
    kept = []
    for i in range(n):
        got = admission_policy(i)
        if got is None:
            cnt["not carried"] += 1
            continue
        p, made = got
        body, binding = made.documents
        spec = body["spec"]
        for _ in range(6):
            asked = request_for(p)
            if asked is None:
                continue
            row, req, violated = asked
            told = vap.decide(body, [binding], req).outcome
            if told == "not-matched":
                cnt["not matched"] += 1
                if violated:
                    bad.append(("not matched", i, violated, told, p))
                continue
            mine = told == "denied"
            rows.append(
                (
                    {
                        "Variables": [
                            {"Name": v["name"], "Expression": v["expression"]} for v in spec.get("variables", [])
                        ],
                        "Expression": spec["validations"][0]["expression"],
                        "Conditions": [m["expression"] for m in spec.get("matchConditions", [])],
                        **row,
                    },
                    violated,
                    mine,
                    p,
                )
            )
    for (row, violated, mine, p), line in zip(rows, ask(oracle, [r[0] for r in rows]), strict=True):
        try:
            real = refuses(line)
        except ValueError as exc:
            bad.append(("kubernetes", 0, violated, str(exc), p))
            continue
        cnt[f"violated {violated}, refused {real}"] += 1
        if real != violated or mine != violated:
            bad.append(("kubernetes", 0, violated, (real, mine), p))
        kept.append(
            {
                "policy": p,
                "request": {k: v for k, v in row.items() if k not in ("Variables", "Expression", "Conditions")},
                "expression": row["Expression"],
                "refused": real,
            }
        )
    if record:
        keep(record, kept)
    return cnt, bad


def keep(path, rows):
    with Path(path).open("wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0, filename="") as z:
        z.write(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stackrox")
    ap.add_argument("--kubernetes")
    ap.add_argument("--images", action="store_true", help="with --stackrox: images and files")
    ap.add_argument("--record")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cases", type=int, default=500)
    a = ap.parse_args()
    if bool(a.stackrox) == bool(a.kubernetes):
        ap.error("give one oracle")
    R.seed(a.seed)
    cnt, bad = (
        (images_against_stackrox if a.images else against_stackrox)(a.stackrox, a.cases, a.record)
        if a.stackrox
        else against_kubernetes(a.kubernetes, a.cases, a.record)
    )
    for k, v in sorted(cnt.items()):
        print(f"{v:8} {k}")
    print(f"{len(bad)} differ")
    seen = Counter()
    for b in sorted(bad, key=lambda b: len(json.dumps(b[4]))):  # The smallest of each kind says the most
        seen[b[0], str(b[2])[:40], str(b[3])[:40]] += 1
        if seen[b[0], str(b[2])[:40], str(b[3])[:40]] <= 3:
            print(*map(str, b[:4]), json.dumps(b[4])[:6000])
    return 1 if bad or not cnt else 0


if __name__ == "__main__":
    sys.exit(main())
