"""What `kube-noob policy exemptions` says an exemption covers, against a real Kyverno (G615).

Usage (in CI, on a kind cluster with Kyverno installed): python scripts/exemption_kind_test.py

A policy refuses every Pod with one label. For each exemption the script asks `exemptions.covers` about six Pods, two
names in three namespaces, then creates the exemption and sends the six with a server-side dry-run. The prediction
holds when exactly the Pods it called exempt are admitted, and the policy refuses all six again once the exemption is
gone. Every case exempts at least one of them, so none can hold before Kyverno has read the object. An exemption the
report calls wide must have let in both names in one namespace, and one it calls narrow must not have. The results are
printed as GitHub annotations.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from typing import Any

from kube_noob import exemptions
from kube_noob.yamlio import documents_from_objects

KUBECTL = shutil.which("kubectl") or "kubectl"
SPACES = ("exm-a", "exm-b", "exm-c")
GRANTS = "exm-grants"
NAMES = ("web-1", "other")
PROBES = [(n, ns) for ns in SPACES for n in NAMES]

NEW_POLICY: dict[str, Any] = {
    "apiVersion": "policies.kyverno.io/v1",
    "kind": "ValidatingPolicy",
    "metadata": {"name": "exm-new"},
    "spec": {
        "validationActions": ["Deny"],
        "matchConstraints": {
            "resourceRules": [
                {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}
            ]
        },
        "matchConditions": [{"name": "probe", "expression": "object.metadata.?labels.?exm.orValue('') == 'on'"}],
        "validations": [{"expression": "false", "message": "exm-new refused"}],
    },
}
OLD_POLICY: dict[str, Any] = {
    "apiVersion": "kyverno.io/v1",
    "kind": "ClusterPolicy",
    "metadata": {"name": "exm-old"},
    "spec": {
        "background": False,
        "rules": [
            {
                "name": "refuse",
                "match": {"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": {"exm": "on"}}}}]},
                "validate": {"failureAction": "Enforce", "message": "exm-old refused", "deny": {}},
            }
        ],
    },
}


def new(**spec: Any) -> dict[str, Any]:
    return {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "PolicyException",
        "metadata": {"name": "exm", "namespace": GRANTS},
        "spec": {"policyRefs": [{"kind": "ValidatingPolicy", "name": "exm-new"}], **spec},
    }


def cel(*expressions: str) -> list[dict[str, str]]:
    return [{"name": f"c{i}", "expression": e} for i, e in enumerate(expressions)]


def old(rules: list[str], **match: Any) -> dict[str, Any]:
    return {
        "apiVersion": "kyverno.io/v2",
        "kind": "PolicyException",
        "metadata": {"name": "exm", "namespace": GRANTS},
        "spec": {"exceptions": [{"policyName": "exm-old", "ruleNames": rules}], "match": match},
    }


def pods(**resources: Any) -> dict[str, Any]:
    return {"resources": {"kinds": ["Pod"], **resources}}


NAME, SPACE = "object.metadata.name", "object.metadata.namespace"
CASES: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    ("new-no-conditions", NEW_POLICY, new()),
    ("new-empty-conditions", NEW_POLICY, new(matchConditions=[])),
    ("new-true", NEW_POLICY, new(matchConditions=cel("true"))),
    ("new-kind-only", NEW_POLICY, new(matchConditions=cel("object.kind == 'Pod'"))),
    ("new-namespace", NEW_POLICY, new(matchConditions=cel(f"{SPACE} == 'exm-a'"))),
    ("new-name-and-namespace", NEW_POLICY, new(matchConditions=cel(f"{NAME} == 'web-1' && {SPACE} == 'exm-a'"))),
    ("new-two-conditions", NEW_POLICY, new(matchConditions=cel(f"{NAME} == 'web-1'", f"{SPACE} in ['exm-b']"))),
    ("new-prefix", NEW_POLICY, new(matchConditions=cel(f"({NAME}.startsWith('web-'))"))),
    ("new-namespace-object", NEW_POLICY, new(matchConditions=cel("namespaceObject.metadata.name == 'exm-b'"))),
    ("old-kind-only", OLD_POLICY, old(["refuse"], any=[pods()])),
    ("old-every-rule", OLD_POLICY, old(["*"], any=[pods(namespaces=["exm-a"])])),
    ("old-star-name", OLD_POLICY, old(["refuse"], any=[pods(names=["*"], namespaces=["exm-b"])])),
    ("old-name", OLD_POLICY, old(["refuse"], any=[pods(names=["web-*"], namespaces=["exm-a"])])),
    ("old-any", OLD_POLICY, old(["refuse"], any=[pods(names=["web-1"]), pods(namespaces=["exm-b"])])),
    ("new-elsewhere", NEW_POLICY, new(matchConditions=cel(f"{SPACE} == 'exm-c'"))),
    ("old-elsewhere", OLD_POLICY, old(["refuse"], any=[pods(namespaces=["exm-c"])])),
    ("old-all", OLD_POLICY, old(["refuse"], all=[pods(names=["web-1"]), pods(namespaces=["exm-b"])])),
]


def kubectl(*args: str, stdin: Any = None) -> tuple[int, str]:
    sent = json.dumps(stdin) if stdin is not None else None
    out = subprocess.run([KUBECTL, *args], input=sent, capture_output=True, text=True, timeout=120, check=False)
    return out.returncode, " ".join((out.stdout + out.stderr).split())


def must(*args: str, stdin: Any = None) -> str:
    # Kyverno checks its own objects through a webhook, and right after its restart that call can time out. Only that is
    # tried again: a policy or an exception Kyverno refuses is a failure at once.
    end = time.monotonic() + 180
    while True:
        code, said = kubectl(*args, stdin=stdin)
        if not code:
            return said
        if "failed calling webhook" not in said or time.monotonic() > end:
            raise SystemExit(f"::error title=exemptions setup::kubectl {' '.join(args)[:200]}: {said[:800]}")
        time.sleep(3)


def admitted(policy: str, name: str, namespace: str) -> bool | str:
    """Whether the Pod gets in; text when it was stopped by something other than this policy."""
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace, "labels": {"exm": "on"}},
        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}]},
    }
    code, said = kubectl("create", "--dry-run=server", "-f", "-", stdin=pod)
    return True if code == 0 else False if f"{policy} refused" in said else said[:300]


def observe(policy: str) -> dict[tuple[str, str], bool | str]:
    return {p: admitted(policy, *p) for p in PROBES}


def until(policy: str, wanted: dict[tuple[str, str], Any], seconds: int) -> dict[tuple[str, str], bool | str]:
    end = time.monotonic() + seconds
    while (seen := observe(policy)) != wanted and time.monotonic() < end:
        time.sleep(2)
    return seen


def predict(exception: dict[str, Any]) -> tuple[dict[tuple[str, str], bool | None], bool | None]:
    found, missing, _ = exemptions.read([("case", documents_from_objects([exception]))])
    if len(found) != 1 or missing:
        raise SystemExit(f"::error title=exemptions::the exemption was not read: {missing}")
    return {p: exemptions.covers(found[0], *p) for p in PROBES}, exemptions.wide(found[0])[0]


def allow_exceptions() -> None:
    where = ("-n", "kyverno", "deployment/kyverno-admission-controller")
    deploy = json.loads(must("get", *where, "-o", "json"))
    flags = {"--enablePolicyException": "true", "--exceptionNamespace": GRANTS}
    containers = deploy["spec"]["template"]["spec"]["containers"]
    at = next(i for i, c in enumerate(containers) if any(a.partition("=")[0] in flags for a in c.get("args", [])))
    kept = [a for a in containers[at]["args"] if a.partition("=")[0] not in flags]
    patch = [
        {
            "op": "replace",
            "path": f"/spec/template/spec/containers/{at}/args",
            "value": kept + [f"{k}={v}" for k, v in flags.items()],
        }
    ]
    must("patch", *where, "--type=json", "-p", json.dumps(patch))
    must("rollout", "status", *where, "--timeout=300s")


def main() -> int:
    for ns in (*SPACES, GRANTS):
        must("create", "namespace", ns)
    allow_exceptions()
    refused = dict.fromkeys(PROBES, False)
    bad = 0
    active: dict[str, Any] | None = None
    for title, policy, exception in sorted(CASES, key=lambda c: str(c[1]["kind"]), reverse=True):
        if policy is not active:
            if active is not None:
                must("delete", "-f", "-", "--wait=true", stdin=active)
            must("create", "-f", "-", stdin=policy)
            active = policy
        name = policy["metadata"]["name"]
        before = until(name, refused, 120)
        if before != refused:
            print(f"::error title=exemptions {title}::the policy does not refuse the Pods to begin with: {before}")
            return 1
        wanted, broad = predict(exception)
        must("create", "-f", "-", stdin=exception)
        seen = until(name, wanted, 60)
        time.sleep(3)
        again = observe(name)
        # Without the exemption the same policy refuses all six again, so it was the exemption that let them in.
        must("delete", "-f", "-", "--wait=true", stdin=exception)
        after = until(name, refused, 120)
        spread = any(all(again[n, ns] is True for n in NAMES) for ns in SPACES)
        ok = seen == wanted == again and after == refused and broad is spread
        bad += not ok
        said = ", ".join(f"{ns}/{n}={v}" for (n, ns), v in wanted.items())
        got = ", ".join(f"{ns}/{n}={v}" for (n, ns), v in again.items())
        level = "notice" if ok else "error"
        print(
            f"::{level} title=exemptions {title}::{'ok' if ok else 'FAIL'} wide={broad} predicted {said}; seen {got}; "
            f"refused again after: {after == refused}",
            flush=True,
        )
    print(f"exemptions: {len(CASES) - bad} of {len(CASES)} predictions held")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
