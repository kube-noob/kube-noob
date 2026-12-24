"""What `kube-noob posture off-switch` says an account can switch off, tried with that account's own token (G624).

Usage (in CI, on a kind cluster): python scripts/off_switch_kind_test.py

The objects of a sensor, a policy engine, an admission policy and Pod Security are created without the tools behind
them, which nothing here needs. An account is made for each case below. The cluster is exported and read, and for every
ServiceAccount in it, the cases' and the cluster's own, a token is asked for and each switch is tried with it, as a dry
run: a delete, and a patch that changes nothing. The tools an account can stop must be the ones that the report reads
from its rights, for every account, and what is said of a case must be what the case is for.
"""

from __future__ import annotations

import base64
import json
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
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
    "labels-from-inside": ({PSA}, "off-shop", [rule("", "namespaces", "patch")]),
    "deletes-from-inside": ({FALCO}, "off-falco", [rule("", "namespaces", "delete")]),
    "deletes-another-namespace": (set(), SPACE, [rule("", "namespaces", "delete", "patch")]),
    "deletes-the-service": ({KYVERNO}, "off-kyverno", [rule("", "services", "delete")]),
    # a mutating webhook of its own rewrites every new pod, and so takes the cluster
    "all-in-the-group": ({FALCO, KYVERNO, VAP, PSA}, "", [rule(ADMISSION, "*", "*")]),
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
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "rules", "namespace": "off-kyverno"}},
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "svc", "namespace": "off-kyverno"},
            "spec": {"ports": [{"port": 443}]},
        },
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


def request(who: Attacker, method: str, path: str) -> bool:
    """Whether the API server does it, as a dry run: a patch that changes nothing, or a delete."""
    given = dict(x.removeprefix("--").split("=", 1) for x in who.base)
    asked = urllib.request.Request(  # noqa: S310 -- the cluster's own address
        f"{given['server']}{path}?dryRun=All",
        method=method,
        data=b"{}" if method == "PATCH" else None,
        headers={"Authorization": f"Bearer {given['token']}", "Content-Type": "application/merge-patch+json"},
    )
    trust = ssl.create_default_context(cafile=given["certificate-authority"])
    try:
        with urllib.request.urlopen(asked, context=trust, timeout=60) as answer:  # noqa: S310
            return 200 <= answer.status < 300
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            raise SystemExit(
                f"::error title=off-switch setup::{method} {path}: {exc.code} {exc.read()[:300]!r}"
            ) from exc
        return False


def tried(who: Attacker) -> set[str]:
    """The tools it stops, by what the API server lets it do."""
    falco, kyverno, hooks = "off-falco", "off-kyverno", f"/apis/{ADMISSION}/v1"
    apps, core = "/apis/apps/v1", "/api/v1"
    stops = [
        (FALCO, f"{apps}/namespaces/{falco}/daemonsets/falco", "daemonsets.apps/falco", falco),
        (FALCO, f"{core}/namespaces/{falco}/configmaps/rules", "configmaps/rules", falco),
        (KYVERNO, f"{apps}/namespaces/{kyverno}/deployments/admission", "deployments.apps/admission", kyverno),
        (KYVERNO, f"{core}/namespaces/{kyverno}/configmaps/rules", "configmaps/rules", kyverno),
        (KYVERNO, f"{core}/namespaces/{kyverno}/services/svc", "services/svc", kyverno),
    ]
    for tool, kind, name in (
        (KYVERNO, "validatingwebhookconfigurations", "off-hook"),
        (VAP, "validatingadmissionpolicies", "off-policy"),
        (VAP, "validatingadmissionpolicybindings", "off-policy"),
    ):
        stops.append((tool, f"{hooks}/{kind}/{name}", f"{kind}.{ADMISSION}/{name}", ""))
    found = set()
    for tool, path, resource, ns in stops:
        where = ("-n", ns) if ns else ()
        # a PUT would need the whole object, so whether it may update is asked
        if request(who, "DELETE", path) or request(who, "PATCH", path) or who.may("update", resource, *where):
            found.add(tool)
    scale = f"{apps}/namespaces/{kyverno}/deployments/admission/scale"
    scales = who.may("update", "deployments.apps/admission", "--subresource=scale", "-n", kyverno)
    if scales or request(who, "PATCH", scale):
        found.add(KYVERNO)
    for ns, tool in ((falco, FALCO), (kyverno, KYVERNO)):
        if request(who, "DELETE", f"{core}/namespaces/{ns}"):
            found.add(tool)
    if request(who, "PATCH", f"{core}/namespaces/off-shop") or who.may(
        "update", "namespaces/off-shop", "-n", "off-shop"
    ):
        found.add(PSA)
    return found


def main() -> int:
    for o in objects():
        must("apply", "-f", "-", stdin=o)
    export = json.loads(must("get", KINDS, "-A", "-o", "json"))["items"]
    files = [("cluster", documents_from_objects(export))]
    report = offswitch.report(files)
    print(offswitch.text(report))
    said = {f["account"]: set(f["tools"]) for f in report["findings"]}
    search = offswitch._Search(_Reading(files).cluster(), offswitch.find_tools(export), [])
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
        if reads != did or (case is not None and case != said.get(who, set())):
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
