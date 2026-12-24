"""What `kube-noob posture off-switch` says an account can switch off, tried with that account's own token (G623).

Usage (in CI, on a kind cluster): python scripts/off_switch_kind_test.py

The objects of a sensor, a policy engine, an admission policy and Pod Security are created without the tools behind
them, which nothing here needs. An account is made for each case below. The cluster is exported and read, and for every
ServiceAccount in it, the cases' and the cluster's own, a token is asked for and each switch is tried with it: a delete
as a server-side dry run, and a change by asking the API server whether it may. The tools an account can stop must be
the ones that the report reads from its rights, for every account.
"""

from __future__ import annotations

import base64
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from one_node_kind_test import RBAC, Attacker, account, bound, must, rule

from kube_noob import offswitch
from kube_noob.onenode import _Reading
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
SPACE = "off-switch"
ADMISSION = "admissionregistration.k8s.io"
FALCO, KYVERNO, VAP, PSA = "Falco", "Kyverno", "ValidatingAdmissionPolicy", "Pod Security"
KINDS = (
    "nodes,pods,daemonsets,deployments,statefulsets,replicasets,jobs,cronjobs,serviceaccounts,roles,rolebindings,"
    "clusterroles,clusterrolebindings,namespaces,configmaps,validatingwebhookconfigurations,"
    "mutatingwebhookconfigurations,validatingadmissionpolicies,validatingadmissionpolicybindings"
)
#: account -> (the tools it can switch off, the namespace of its rights or "" for the cluster, its rights)
CASES: dict[str, tuple[set[str], str, list[Obj]]] = {
    "deletes-the-sensor": ({FALCO}, "off-falco", [rule("apps", "daemonsets", "delete")]),
    "patches-the-sensor": ({FALCO}, "off-falco", [rule("apps", "daemonsets", "patch", names=("falco",))]),
    "another-sensor": (set(), "off-falco", [rule("apps", "daemonsets", "delete", names=("other",))]),
    "another-namespace": (set(), "default", [rule("apps", "daemonsets", "delete")]),
    "reads-the-sensor": (set(), "off-falco", [rule("apps", "daemonsets", "get", "list", "create")]),
    "empties-its-rules": ({FALCO}, "off-falco", [rule("", "configmaps", "update")]),
    "deletes-namespaces": ({FALCO, KYVERNO}, "", [rule("", "namespaces", "delete")]),
    "labels-namespaces": ({PSA}, "", [rule("", "namespaces", "patch")]),
    "labels-one": ({PSA}, "", [rule("", "namespaces", "patch", names=("off-shop",))]),
    "scales-the-engine": ({KYVERNO}, "off-kyverno", [rule("apps", "deployments/scale", "patch")]),
    "deletes-webhooks": ({KYVERNO}, "", [rule(ADMISSION, "validatingwebhookconfigurations", "delete")]),
    "another-webhook": (set(), "", [rule(ADMISSION, "validatingwebhookconfigurations", "delete", names=("other",))]),
    "deletes-policies": ({VAP}, "", [rule(ADMISSION, "validatingadmissionpolicies", "delete")]),
    "deletes-bindings": ({VAP}, "", [rule(ADMISSION, "validatingadmissionpolicybindings", "delete")]),
    "all-in-the-group": ({KYVERNO, VAP}, "", [rule(ADMISSION, "*", "*")]),
    "everything": ({FALCO, KYVERNO, VAP, PSA}, "", [rule("*", "*", "*")]),
}


def runs(kind: str, name: str, ns: str, image: str, **more: Any) -> Obj:
    label = {"app": name}
    mount = {"volumeMounts": [{"name": "rules", "mountPath": "/rules"}]}
    pod = {
        "nodeSelector": {"off-switch": "never"},  # the object is what is read: no pod of it has to run
        "containers": [{"name": "c", "image": image, **mount}],
        "volumes": [{"name": "rules", "configMap": {"name": "rules"}}],
    }
    template = {"metadata": {"labels": label}, "spec": pod}
    spec = {"selector": {"matchLabels": label}, "template": template, **more}
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": ns}, "spec": spec}


def objects() -> list[Obj]:
    spaces = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in (SPACE, "off-falco")]
    spaces.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "off-kyverno"}})
    label = {"pod-security.kubernetes.io/enforce": "baseline"}
    spaces.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "off-shop", "labels": label}})
    service = {"namespace": "off-kyverno", "name": "svc"}
    hook = {"name": "a.example.com", "clientConfig": {"service": service}, "sideEffects": "None"}
    api = {"apiVersion": f"{ADMISSION}/v1"}
    matches = {"resourceRules": [{"apiGroups": ["x.example.com"], "apiVersions": ["v1"], "resources": ["x"]}]}
    matches["resourceRules"][0]["operations"] = ["CREATE"]
    policy = {"matchConstraints": matches, "validations": [{"expression": "true"}]}
    out = [
        *spaces,
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "rules", "namespace": "off-falco"}},
        runs("DaemonSet", "falco", "off-falco", "docker.io/falcosecurity/falco:0.43.0"),
        runs("Deployment", "admission", "off-kyverno", "ghcr.io/kyverno/kyverno:v1.19.0", replicas=0),
        {
            **api,
            "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": "off-hook"},
            "webhooks": [{**hook, "admissionReviewVersions": ["v1"]}],
        },
        {**api, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "off-policy"}, "spec": policy},
        {
            **api,
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "off-policy"},
            "spec": {"policyName": "off-policy", "validationActions": ["Deny"]},
        },
    ]
    for name, (_tools, ns, rules) in CASES.items():
        kind, meta = "" if ns else "Cluster", {"name": f"off-{name}", **({"namespace": ns} if ns else {})}
        out += [
            account(name, SPACE),
            {"apiVersion": f"{RBAC}/v1", "kind": f"{kind}Role", "metadata": meta, "rules": rules},
            bound(meta["name"], ns, meta["name"], {"kind": "ServiceAccount", "name": name, "namespace": SPACE}),
        ]
    return out


def tried(who: Attacker) -> set[str]:
    """The tools it stops, by what the API server lets it do."""

    def stops(kind: str, name: str, ns: str = "", verbs: tuple[str, ...] = ("update", "patch")) -> bool:
        where = ("-n", ns) if ns else ()
        if who.does(*where, "delete", kind, name, "--dry-run=server", "--wait=false"):
            return True
        return any(who.may(v, f"{kind}/{name}", *where) for v in verbs)

    hooks, policies = f"validatingwebhookconfigurations.{ADMISSION}", f"validatingadmissionpolicies.{ADMISSION}"
    gone = {
        n: who.does("delete", "namespace", n, "--dry-run=server", "--wait=false") for n in ("off-falco", "off-kyverno")
    }
    scales = any(
        who.may(v, "deployments.apps/admission", "--subresource=scale", "-n", "off-kyverno")
        for v in ("update", "patch")
    )
    labels = any(who.may(v, "namespaces/off-shop") for v in ("update", "patch"))
    found = {
        FALCO: gone["off-falco"]
        or stops("daemonsets.apps", "falco", "off-falco")
        or stops("configmaps", "rules", "off-falco"),
        KYVERNO: gone["off-kyverno"]
        or scales
        or stops("deployments.apps", "admission", "off-kyverno")
        or stops(hooks, "off-hook"),
        VAP: stops(policies, "off-policy") or stops(f"validatingadmissionpolicybindings.{ADMISSION}", "off-policy"),
        PSA: labels,
    }
    return {k for k, worked in found.items() if worked}


def main() -> int:
    for o in objects():
        must("apply", "-f", "-", stdin=o)
    export = json.loads(must("get", KINDS, "-A", "-o", "json"))["items"]
    files = [("cluster", documents_from_objects(export))]
    report = offswitch.report(files)
    print(offswitch.text(report))
    said = {f["account"]: set(f["tools"]) for f in report["findings"]}
    search = offswitch._Search(_Reading(files).cluster(), offswitch.find_tools(export))
    view = json.loads(must("config", "view", "--raw", "--minify", "-o", "json"))["clusters"][0]["cluster"]
    node = next(o["metadata"]["name"] for o in export if o["kind"] == "Node")
    accounts = sorted(
        (o["metadata"]["namespace"], o["metadata"]["name"]) for o in export if o["kind"] == "ServiceAccount"
    )
    wrong: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        ca = Path(tmp) / "ca.crt"
        ca.write_bytes(base64.b64decode(view["certificate-authority-data"]))
        with ThreadPoolExecutor(6) as pool:
            done = list(pool.map(lambda a: tried(Attacker(view["server"], str(ca), a, node)), accounts))
    for a, did in zip(accounts, done, strict=True):
        who = f"{a[0]}/{a[1]}"
        reads = set(search.direct(a))
        case = CASES[a[1]][0] if a[0] == SPACE and a[1] in CASES else None
        if reads != did or (case is not None and not (case == did == said.get(who, set()))):
            wrong.append(
                f"{who}: its rights are read as {sorted(reads)}, it did {sorted(did)}, said {sorted(said.get(who, ()))}"
            )
    for w in wrong:
        print(f"::error title=off-switch::{w}")
    others = {w: sorted(t) for w, t in said.items() if not w.startswith(f"{SPACE}/")}
    print(f"::notice title=off-switch::{len(accounts)} accounts tried, {len(wrong)} wrong; the cluster's own: {others}")
    print(f"::notice title=off-switch, notes::{report['notes']}; {[x['what'] for x in report['notDetermined']][:5]}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
