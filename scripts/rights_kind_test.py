#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of a change to RBAC to a real API server (G636).

Each case makes an account, a pod that runs as it and what gives it its rights, asks `plan` about a command, and runs
the command. The API server is asked before and after what the account may do (SubjectAccessReview), over every
combination of a few namespaces, verbs and resources, two of which nobody names anywhere. Every right that is lost must
be one that was predicted, and every prediction must have come true for something.

Usage: python scripts/rights_kind_test.py --out rights.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import itertools
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

Obj = dict[str, Any]
GROUP = "rbac.authorization.k8s.io"
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.47"
PORT = 18635
#: name, the command after `kubectl` ("" applies the files of the case), the verdict, whether anything is lost, gained
CASES: list[tuple[str, str, str, bool, bool]] = [
    ("rights-binding", "delete rolebinding app", "deny", True, False),
    ("rights-still-held", "delete rolebinding app", "allow", False, False),
    ("rights-role", "delete role app", "deny", True, False),
    ("rights-edit", "", "deny", True, True),
    ("rights-group", "delete clusterrolebinding kn-rights-group", "deny", True, False),
    ("rights-one-place-left", "delete clusterrolebinding kn-rights-one-place-left", "deny", True, False),
    ("rights-aggregated", "delete clusterrole kn-rights-aggregated-part", "deny", True, False),
    ("rights-role-ref", "", "deny", False, False),
    ("rights-power", "", "deny", False, True),
    ("rights-account", "delete serviceaccount app", "deny", False, False),
]
VERBS, SPACES = ("get", "list", "create", "zz"), ("", "kn-elsewhere")
THINGS = (
    ("", "configmaps", ""),
    ("", "secrets", ""),
    ("", "pods", "log"),
    ("apps", "deployments", ""),
    ("zz", "zz", ""),
)


def rbac(what: str, name: str, ns: str = "", **rest: Any) -> Obj:
    labels = {"labels": rest.pop("labels")} if "labels" in rest else {}
    meta = {"name": name, **({"namespace": ns} if ns else {}), **labels}
    return {"apiVersion": f"{GROUP}/v1", "kind": what, "metadata": meta, **rest}


def binding(what: str, name: str, role: str, subject: Obj, ns: str = "") -> Obj:
    of, _, named = role.partition("/")
    return rbac(what, name, ns, roleRef={"apiGroup": GROUP, "kind": of, "name": named}, subjects=[subject])


def rule(verbs: list[str], resources: list[str], group: str = "") -> Obj:
    return {"apiGroups": [group], "resources": resources, "verbs": verbs}


def case(name: str, ns: str) -> tuple[list[Obj], list[Obj]]:
    """What is there, and what the files of the command hold."""
    me = {"kind": "ServiceAccount", "name": "app", "namespace": ns}
    role = rbac("Role", "app", ns, rules=[rule(["get", "list"], ["configmaps", "secrets", "pods/log"])])
    mine = binding("RoleBinding", "app", "Role/app", me, ns)
    wide = rbac(
        "ClusterRole", ns, rules=[rule(["get"], ["configmaps", "secrets"]), rule(["*"], ["deployments"], "apps")]
    )
    if name == "rights-still-held":
        more = rbac("ClusterRole", ns, rules=[rule(["*"], ["*"])])
        return [role, mine, more, binding("RoleBinding", "more", f"ClusterRole/{ns}", me, ns)], []
    if name == "rights-edit":
        return [role, mine], [rbac("Role", "app", ns, rules=[rule(["get", "create"], ["configmaps", "secrets"])])]
    if name == "rights-group":
        group = {"kind": "Group", "name": f"system:serviceaccounts:{ns}", "apiGroup": GROUP}
        return [wide, binding("ClusterRoleBinding", ns, f"ClusterRole/{ns}", group)], []
    if name == "rights-one-place-left":
        return [role, mine, wide, binding("ClusterRoleBinding", ns, f"ClusterRole/{ns}", me)], []
    if name == "rights-aggregated":
        pick = {"clusterRoleSelectors": [{"matchLabels": {"kn-to": "whole"}}]}
        part = rbac("ClusterRole", f"{ns}-part", labels={"kn-to": "whole"}, rules=wide["rules"])
        whole = rbac("ClusterRole", f"{ns}-whole", aggregationRule=pick, rules=[])
        return [part, whole, binding("ClusterRoleBinding", ns, f"ClusterRole/{ns}-whole", me)], []
    if name == "rights-role-ref":
        return [role, mine, wide], [binding("RoleBinding", "app", f"ClusterRole/{ns}", me, ns)]
    if name == "rights-power":
        return [], [binding("ClusterRoleBinding", ns, "ClusterRole/cluster-admin", me)]
    return [role, mine], []


def post(path: str, body: Obj) -> Obj:
    """Through `kubectl proxy`, since a kubectl for each question takes longer than the whole test may."""
    request = urllib.request.Request(  # this machine's own proxy
        f"http://127.0.0.1:{PORT}{path}", json.dumps(body).encode(), {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310  # http, and this machine
        return dict(json.loads(answer.read()))


def may(ns: str) -> dict[tuple[str, ...], bool]:
    """What the API server says the account may do."""
    groups = ["system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"]
    out: dict[tuple[str, ...], bool] = {}
    for space, verb, (group, resource, sub) in itertools.product((ns, *SPACES), VERBS, THINGS):
        asks = {"namespace": space, "verb": verb, "group": group, "resource": resource, "subresource": sub}
        spec = {"user": f"system:serviceaccount:{ns}:app", "groups": groups, "resourceAttributes": asks}
        review = {"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": spec}
        said = post("/apis/authorization.k8s.io/v1/subjectaccessreviews", review)
        out[(space, verb, group, f"{resource}/{sub}" if sub else resource)] = bool(said["status"].get("allowed"))
    return out


def known(ns: str) -> bool:
    """Whether the API server takes the token that the pod holds."""
    token = kind.kubectl("-n", ns, "exec", "app", "--", "cat", "/var/run/secrets/kubernetes.io/serviceaccount/token")
    review = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token}}
    return bool(post("/apis/authentication.k8s.io/v1/tokenreviews", review)["status"].get("authenticated"))


def covers(right: Obj, asked: tuple[str, ...]) -> bool:
    space, verb, group, resource = asked
    sub = resource.partition("/")[2]
    return bool(
        "path" not in right
        and right["namespace"] in ("", space)
        and right["verb"] in ("*", verb)
        and right["apiGroup"] in ("*", group)
        and (right["resource"] in ("*", resource) or (sub and right["resource"] == f"*/{sub}"))
        and not right["name"]
    )


def compared(way: str, rights: list[Obj], real: list[tuple[str, ...]]) -> list[str]:
    missed = [q for q in real if not any(covers(r, q) for r in rights)]
    # A right to list pods that nobody asked about here cannot be held against it: only what the questions cover is.
    asked = {(g, f"{r}/{s}" if s else r) for g, r, s in THINGS}
    false = [r for r in rights if "path" not in r and ((r["apiGroup"], r["resource"]) in asked or r["resource"] == "*")
             and r["verb"] in (*VERBS, "*") and not any(covers(r, q) for q in real)]  # fmt: skip
    return [*([f"{way} and not predicted: {missed[:3]}"] if missed else []),
            *([f"predicted as {way} and not so: {false[:3]}"] if false else [])]  # fmt: skip


def run_case(name: str, line: str, verdict: str, loses: bool, gains: bool) -> list[str]:
    ns, problems = f"kn-{name}", []
    kind.kubectl("create", "namespace", ns)
    there, files = case(name, ns)
    account = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "app", "namespace": ns}}
    box = {"name": "app", "image": IMAGE, "command": ["sleep", "3600"]}
    spec = {"serviceAccountName": "app", "terminationGracePeriodSeconds": 0, "containers": [box]}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "app", "namespace": ns}, "spec": spec}
    kind.apply([account, *there])
    kind.apply([pod])
    kind.kubectl("-n", ns, "wait", "--for=condition=Ready", "pod/app", "--timeout=180s")
    time.sleep(5)  # the controller that collects rules, and the cache the API server answers from
    before = may(ns)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        path = Path(tmp) / "change.json"
        path.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": files}), encoding="utf-8")
        command = f"kubectl -n {ns} {line or f'apply -f {path.relative_to(Path.cwd())}'}"
        code, said = kind.noob("plan", command)
        done = subprocess.run(
            [kind.KUBECTL, *command.split()[1:]], capture_output=True, text=True, timeout=120, check=False
        )
    if (done.returncode != 0) != bool(said["blocks"]):
        problems.append(f"kubectl said {done.stderr.strip()[:200]!r}, and plan says it is blocked by {said['blocks']}")
    time.sleep(3)
    after = may(ns)
    lost, new = ([q for q in before if (before[q], after[q]) == want] for want in ((True, False), (False, True)))
    access = said.get("access") or {"lost": [], "gained": []}
    of_me = f"ServiceAccount {ns}/app"
    rows = {way: [r for x in access[way] if x["account"] == of_me for r in x["rights"]] for way in access}
    problems += compared("lost", rows["lost"], lost) + compared("gained", rows["gained"], new)
    if (bool(lost), bool(new)) != (loses, gains):
        problems.append(f"the case is not what it says: {len(lost)} rights were lost and {len(new)} gained")
    if said["verdict"] != verdict or code != {"allow": 0, "deny": 1}[verdict]:
        problems.append(f"plan says {said['verdict']} (exit {code}), expected {verdict}: {said['notDetermined'][:2]}")
    if name == "rights-account":
        if known(ns):
            problems.append("the API server still takes the token of the pod")
        if not any("refuses the token" in x for x in said["loses"]):
            problems.append(f"plan does not say that the token ends: {said['loses']}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: dict[str, list[str]] = {}
    kind.kubectl("create", "namespace", SPACES[1], check=False)

    def one(row: tuple[str, str, str, bool, bool]) -> list[str]:
        try:
            return run_case(*row)
        except (OSError, RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]

    proxy = subprocess.Popen([kind.KUBECTL, "proxy", f"--port={PORT}"], stdout=subprocess.DEVNULL)
    try:
        time.sleep(2)
        with ThreadPoolExecutor(5) as pool:
            for row, problems in zip(CASES, pool.map(one, CASES), strict=True):
                record[row[0]] = problems
    finally:
        proxy.terminate()
        proxy.wait(timeout=30)
        for name, *_ in CASES:
            ns = f"kn-{name}"
            kind.kubectl("delete", "clusterrolebinding", ns, "--ignore-not-found", check=False)
            kind.kubectl("delete", "clusterrole", ns, f"{ns}-part", f"{ns}-whole", "--ignore-not-found", check=False)
            kind.kubectl("delete", "namespace", ns, "--wait=false", check=False)
        kind.kubectl("delete", "namespace", SPACES[1], "--wait=false", check=False)
    for name, problems in record.items():
        print(f"{'FAIL' if problems else 'ok  '} {name}: {'; '.join(problems) or 'as predicted'}", flush=True)
        for p in problems:
            print(f"::error title=plan {name} on {version}::{p}")
    a.out.write_text(json.dumps({"kubernetes": version, "cases": record}, indent=1) + "\n", encoding="utf-8")
    right = sum(not p for p in record.values())
    print(f"::notice title=access accuracy on {version}::{right} of {len(CASES)} predictions matched the API server")
    return 0 if right == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
