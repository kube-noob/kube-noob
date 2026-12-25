#!/usr/bin/env python3
"""Hold the compiled mutate rules to a real API server: what it makes of an object, and what the files say (G670).

`scripts/kyverno_mutate_parity.py` holds the compiled policies, applied from files, to Kyverno. This holds the same
compiled policies to the API server that will run them: made-up Kyverno policies are compiled to
MutatingAdmissionPolicies (v1 where the cluster serves it, else v1beta1), applied to the cluster of the current
context, and made-up objects are sent with
`--dry-run=server`. The object the server answers with is compared with the object `kube_noob.mutating` works out from
the files for the object as the server took it (with its defaults, which is what a policy is shown).

Kinds without a schema (two CRDs this creates) are compared whole but for their metadata. A Pod, and the metadata of
every kind, is compared in what the files say: the server fills in defaults again after a mutation and leaves out what
is empty, so it may hold more. Where the files say the request is refused, the server
has to refuse it. Everything this creates is named mut-*, in two namespaces of that name, and is deleted at the end.

It needs a cluster that serves MutatingAdmissionPolicy (Kubernetes 1.36 or newer, or 1.34 and 1.35 with the v1beta1
API turned on), and kubectl. Nothing is stored but the policies, the two CRDs and the two namespaces.

Usage: python scripts/kyverno_mutate_kind_test.py [--rounds N] [--seed N] [--api v1|v1beta1] [--keep]
"""

from __future__ import annotations

import argparse
import copy
import json
import random
import subprocess
import sys
import time
from collections import Counter
from typing import Any

from kyverno_mutate_parity import Maker, same

from kube_noob import kyverno_mutate as km
from kube_noob import mutating, vap

Obj = dict[str, Any]
GROUP = "mut.kube-noob.example"
ON, OFF = "mut-on", "mut-off"
_SERVER_SETS = ("uid", "creationTimestamp", "managedFields", "resourceVersion", "generation", "namespace")


def kubectl(*args: str, stdin: str = "") -> tuple[int, str, str]:
    done = subprocess.run(["kubectl", *args], input=stdin, capture_output=True, text=True, timeout=120,  # noqa: S607
                          check=False)  # fmt: skip
    return done.returncode, done.stdout, done.stderr


def served() -> str:
    """The API version the cluster serves MutatingAdmissionPolicy at: v1 where it has it, else v1beta1, else ""."""
    for version in ("v1", "v1beta1"):
        code, out, _ = kubectl("get", "--raw", f"/apis/admissionregistration.k8s.io/{version}")
        if code == 0 and any(
            r.get("name") == "mutatingadmissionpolicies" for r in json.loads(out).get("resources", [])
        ):
            return version
    return ""


def crd(kind: str) -> Obj:
    plural = kind.lower() + "s"
    schema = {"type": "object", "x-kubernetes-preserve-unknown-fields": True}
    return {
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": f"{plural}.{GROUP}"},
        "spec": {"group": GROUP, "scope": "Namespaced",
                 "names": {"kind": kind, "plural": plural, "singular": kind.lower()},
                 "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": schema}}]},
    }  # fmt: skip


def valid_pod(rng: random.Random, name: str) -> Obj:
    """A pod the API server takes, with the parts the made-up overlays reach for."""
    containers = []
    for n in rng.sample(["a", "b", "c"], rng.randint(1, 3)):
        c: Obj = {"name": n, "image": rng.choice(["nginx", "nginx:latest", "busybox:1", "x"])}
        if rng.random() < 0.4:
            c["imagePullPolicy"] = rng.choice(["Always", "IfNotPresent"])
        if rng.random() < 0.5:
            c["env"] = [{"name": e, "value": rng.choice(["x", "y", "1"])} for e in rng.sample(["a", "b", "c"], 2)]
        if rng.random() < 0.4:
            c["securityContext"] = {"runAsNonRoot": rng.choice([True, False])}
        containers.append(c)
    # No token volume: the API server gives it a name of its own making with every request.
    spec: Obj = {"containers": containers, "automountServiceAccountToken": False}
    if rng.random() < 0.5:
        spec["volumes"] = [{"name": n, **rng.choice([{"emptyDir": {}}, {"hostPath": {"path": "/x"}}])}
                           for n in rng.sample(["a", "b", "c"], rng.randint(1, 2))]  # fmt: skip
    if rng.random() < 0.4:
        spec["nodeSelector"] = {k: rng.choice(["x", "y"]) for k in rng.sample(["a", "b", "c"], 2)}
    if rng.random() < 0.3:
        spec["tolerations"] = [{"key": "a", "operator": "Exists"}]
    meta: Obj = {"name": name}
    if rng.random() < 0.6:
        meta["labels"] = {k: rng.choice(["x", "y", "1"]) for k in rng.sample(["a", "b", "c"], 2)}
    if rng.random() < 0.4:
        meta["annotations"] = {k: rng.choice(["x", "y", "true"]) for k in rng.sample(["a", "b", "c"], 2)}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


def pod_overlay(rng: random.Random) -> Obj:
    """An overlay of fields a Pod has, with the anchors and the merges of lists that the library's rules use."""
    out: Obj = {}
    if rng.random() < 0.6:
        word = rng.choice(["labels", "annotations"])
        key = rng.choice(["a", "b", "d"])
        out["metadata"] = {word: {rng.choice([key, f"+({key})"]): rng.choice(["x", "new"])}}
        if rng.random() < 0.3:
            out["metadata"][word][f"({rng.choice(['a', 'b'])})"] = rng.choice(["x", "?*", "!y"])
    spec: Obj = {}
    roll = rng.random()
    if roll < 0.3:
        spec["containers"] = [{"(name)": rng.choice(["*", "a", "b*"]), "imagePullPolicy": "Always"}]
    elif roll < 0.5:
        spec["containers"] = [{"(image)": rng.choice(["*:latest", "nginx*"]),
                               "securityContext": {"+(runAsNonRoot)": True, "privileged": False}}]  # fmt: skip
    elif roll < 0.65:
        spec["containers"] = [{"name": rng.choice(["a", "side"]), "image": "busybox:2",
                               "env": [{"name": "b", "value": "set"}, {"name": "z", "value": "new"}]}]  # fmt: skip
    elif roll < 0.8:
        spec["volumes"] = [{"<(emptyDir)": {}}]
        out.setdefault("metadata", {}).setdefault("annotations", {})["+(safe)"] = "true"
    if rng.random() < 0.3:
        spec["nodeSelector"] = {rng.choice(["a", "+(a)", "z"]): "set"}
    if rng.random() < 0.2:
        # Not tolerations: the API server adds two of its own after the policies ran, to whatever list they left.
        spec["hostAliases"] = [{"ip": "10.0.0.1", "hostnames": ["new"]}]
    if rng.random() < 0.2:
        spec[rng.choice(["+(schedulerName)", "dnsPolicy", "hostname"])] = rng.choice(["ClusterFirst", "x"])
    if spec or not out:
        out["spec"] = spec or {"terminationGracePeriodSeconds": 5}
    return out


def pod_operations(rng: random.Random) -> str:
    """A ``patchesJson6902`` of one to three operations on fields a Pod has. Without variables each is a mutation of
    its own, and the API server reads the Pod back into its kind between two of them."""
    some = [
        {"op": "add", "path": f"/metadata/labels/{rng.choice(['a', 'q', 'r'])}", "value": rng.choice(["x", "new"])},
        {"op": "add", "path": f"/metadata/annotations/{rng.choice(['a', 'k~1v'])}", "value": "set"},
        {"op": "add", "path": "/spec/containers/0/args/-", "value": "last"},
        {"op": "replace", "path": "/spec/containers/0/image", "value": "busybox:2"},
        {"op": "add", "path": f"/spec/containers/{rng.choice([0, 1])}/env/-", "value": {"name": "n", "value": "v"}},
        {"op": "add", "path": "/spec/nodeSelector/z", "value": "set"},
        {"op": "remove", "path": f"/metadata/labels/{rng.choice(['a', 'b'])}"},
        {"op": "add", "path": "/spec/containers/0/securityContext/runAsNonRoot", "value": True},
    ]
    return json.dumps(rng.sample(some, rng.choice([1, 2, 2, 3])))


def stripped(o: Any) -> Any:
    made = copy.deepcopy(o)
    for word in _SERVER_SETS:
        made.get("metadata", {}).pop(word, None)
    return made


def within(mine: Any, theirs: Any) -> bool:
    """Whether the server's object holds all the files' one says. The server leaves out what is empty and fills in
    defaults, and it writes a list in the order it is given."""
    if isinstance(mine, dict):
        if not isinstance(theirs, dict):
            return not mine and theirs is None
        return all(within(v, theirs.get(k)) for k, v in mine.items())
    if isinstance(mine, list):
        if not isinstance(theirs, list):
            return not mine and theirs is None
        return len(mine) == len(theirs) and all(within(a, b) for a, b in zip(mine, theirs, strict=True))
    return mine is None or same(mine, theirs)


def dry_run(o: Obj, namespace: str) -> tuple[bool, Any]:
    sent = {**o, "metadata": {**o["metadata"], "namespace": namespace}}
    code, out, err = kubectl("create", "--dry-run=server", "-o", "json", "-f", "-", stdin=json.dumps(sent))
    if code != 0:
        return False, err.strip()[-300:]
    return True, json.loads(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--rounds", type=int, default=2, help="rounds of 12 made-up policies on 8 made-up objects each")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--keep", action="store_true", help="leave what was created in the cluster")
    ap.add_argument("--json", help="write every count and every listed pair to this file")
    ap.add_argument(
        "--kinds",
        default="Thing,Free,Pod,Pod",
        help="what the made-up policies are for: Pod (a real kind), Thing and Free (two made-up kinds)",
    )
    ap.add_argument("--api", choices=["auto", "v1", "v1beta1"], default="auto",
                    help="the API version of the policies (default: the one the cluster serves)")  # fmt: skip
    a = ap.parse_args()
    api = served() if a.api == "auto" else a.api
    if not api:
        print("the cluster serves no MutatingAdmissionPolicy, at v1 or at v1beta1", file=sys.stderr)
        return 2
    print(f"MutatingAdmissionPolicy {api}")
    totals: Counter[str] = Counter()
    listed: list[Any] = []
    setup = [crd("MutThing"), crd("MutFree")] + [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in (ON, OFF)
    ]
    code, _, err = kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": setup}))
    if code != 0:
        print(f"the cluster did not take the CRDs and namespaces: {err.strip()[-300:]}", file=sys.stderr)
        return 2
    time.sleep(3)
    plurals = {"MutThing": "mutthings", "MutFree": "mutfrees"}
    space = {"apiVersion": "v1", "kind": "Namespace",
             "metadata": {"name": ON, "labels": {"kubernetes.io/metadata.name": ON}}}  # fmt: skip

    def settle(said: Any, took: bool, got: Any, row: dict[str, Any], kind: str, word: str) -> None:
        row.update(files=said.outcome, why=said.why, server=got if not took else stripped(got),
                   expected=stripped(said.object))  # fmt: skip
        if said.outcome == "undetermined":
            totals[word + "cannot say"] += 1
        elif said.outcome == "refused":
            totals[word + ("same: refused" if not took else "DIFFERS: the server took what the files refuse")] += 1
            if took:
                listed.append(row)
        elif not took:
            # A patch that leaves what the kind does not take is refused by the server, and the files do not know
            # the kind: the object the files leave is sent as it is, and has to be refused too.
            plain = stripped(said.object)
            plain["metadata"].pop("namespace", None)
            valid, _ = dry_run(plain, OFF)
            totals[word + ("same: an object the server takes from nobody" if not valid
                           else "DIFFERS: the server refused")] += 1  # fmt: skip
            if valid:
                listed.append(row)
        else:
            mine, theirs = stripped(said.object), stripped(got)
            if kind == "Pod":
                agree = within(mine, theirs)
            else:
                # The metadata of every kind is the API server's own type: an empty list in it is gone.
                agree = within(mine.pop("metadata"), theirs.pop("metadata")) and same(mine, theirs)
            changed = said.outcome == "mutated"
            totals[word + (("same: changed" if changed else "same: as it was") if agree else "DIFFERS")] += 1
            if not agree:
                listed.append(row)

    try:
        for n in range(a.rounds):
            maker = Maker(a.seed + n)
            rng = maker.rng
            cases = []
            applied: list[Obj] = []
            for p in range(12):
                kind = rng.choice(a.kinds.split(","))
                policy = maker.policy(f"mut-{a.seed + n}-{p}", kind, rng.choice([1, 1, 2]))
                real = {"Thing": "MutThing", "Free": "MutFree", "Pod": "Pod"}[kind]
                prefix = f"r{a.seed + n}p{p}"  # of this round alone: a policy of the round before may still be there
                for rule in policy["spec"]["rules"]:
                    rule["match"] = {"any": [{"resources": {"kinds": [real], "names": [f"{prefix}-*"]}}]}
                    if kind == "Pod" and rng.random() < 0.3:
                        rule["mutate"] = {"patchesJson6902": pod_operations(rng)}
                    elif kind == "Pod":
                        rule["mutate"] = {"patchStrategicMerge": pod_overlay(rng)}
                compiled = km.compile_policy(policy, plurals, version=api)
                if any(c.refused for c in compiled.rules) or not compiled.objects:
                    totals["policies not compiled"] += 1
                    continue
                for rule in policy["spec"]["rules"]:
                    how = next(
                        (k for k in ("foreach", "patchesJson6902") if k in rule["mutate"]), "patchStrategicMerge"
                    )
                    totals[f"rules the server took: {how}"] += 1
                totals["policies the server took with variables"] += "{{" in json.dumps(policy)
                compiled.objects[1]["spec"]["matchResources"] = {
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ON}}
                }
                things = []
                for i in range(8):
                    o = valid_pod(rng, f"{prefix}-o{i}") if kind == "Pod" else maker.thing(f"{prefix}-o{i}", kind)
                    if kind != "Pod":
                        o.update(apiVersion=f"{GROUP}/v1", kind=real)
                        o["metadata"] = {"name": o["metadata"]["name"]}
                    things.append(o)
                applied += compiled.objects
                cases.append((policy, compiled, things, kind))
            code, _, err = kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List",
                                                                           "items": applied}))  # fmt: skip
            if code != 0:
                totals["POLICIES THE SERVER DID NOT TAKE"] += 1
                listed.append({"what": "the server did not take the policies", "why": err.strip()[-1500:]})
                kubectl("delete", "--ignore-not-found", "--wait=false", "-f", "-", stdin=json.dumps(
                    {"apiVersion": "v1", "kind": "List", "items": applied}))  # fmt: skip
                continue
            totals["policies the server took"] += len(cases)
            time.sleep(20)  # a policy is in force some seconds after it is stored
            for policy, compiled, things, kind in cases:
                for o in things:
                    fine, plain = dry_run(o, OFF)
                    if not fine:
                        totals["objects the server does not take at all"] += 1
                        continue
                    shown = {**plain, "metadata": {**plain["metadata"], "namespace": ON}}
                    asked = vap.Request(shown, namespace=space, user={"username": "", "groups": []})
                    said = mutating.mutate(compiled.objects[0], compiled.objects[1:], asked)
                    took, got = dry_run(o, ON)
                    settle(said, took, got, {"policy": policy, "object": o}, kind, "")
                # One object of each made-up kind is stored and then changed: the policy is asked on UPDATE too,
                # with the stored object as the old one.
                if kind == "Pod" or not things:
                    continue
                first = things[0]
                code, out, _ = kubectl("create", "-o", "json", "-f", "-", stdin=json.dumps(
                    {**first, "metadata": {**first["metadata"], "namespace": ON}}))  # fmt: skip
                if code != 0:
                    totals["update: the object could not be stored first"] += 1
                    continue
                stored = json.loads(out)
                sent = {**first, "metadata": {"name": first["metadata"]["name"], "namespace": ON,
                                               "labels": {"changed": "yes"},
                                               "resourceVersion": stored["metadata"]["resourceVersion"]}}  # fmt: skip
                carried = {"uid", "creationTimestamp", "generation"}
                kept = {k: v for k, v in stored["metadata"].items() if k in carried}
                shown = {**sent, "metadata": {**kept, **sent["metadata"]}}
                asked = vap.Request(shown, old=stored, operation="UPDATE", namespace=space,
                                    user={"username": "", "groups": []})  # fmt: skip
                said = mutating.mutate(compiled.objects[0], compiled.objects[1:], asked)
                code, out, err = kubectl("replace", "--dry-run=server", "-o", "json", "-f", "-",
                                         stdin=json.dumps(sent))  # fmt: skip
                settle(said, code == 0, json.loads(out) if code == 0 else err.strip()[-300:],
                       {"policy": policy, "object": sent, "old": stored}, kind, "update: ")  # fmt: skip
            if not a.keep:
                kubectl("delete", "--wait=false", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List",
                                                                              "items": applied}))  # fmt: skip
    finally:
        if not a.keep:
            kubectl("delete", "--wait=false", "namespace", ON, OFF)
            kubectl("delete", "--wait=false", "crd", f"mutthings.{GROUP}", f"mutfrees.{GROUP}")
    for word, count in sorted(totals.items()):
        print(f"{count:7d}  {word}")
    for row in listed[:4]:
        print("LISTED", json.dumps(row)[:3000])
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"totals": totals, "listed": listed}, f, indent=1)
    decided = sum(v for k, v in totals.items() if "same" in k)
    if not decided:
        print("nothing was compared", file=sys.stderr)
        return 1
    return 1 if any("DIFFERS" in k or k.startswith("POLICIES") for k in totals) else 0


if __name__ == "__main__":
    sys.exit(main())
