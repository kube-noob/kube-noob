#!/usr/bin/env python3
"""Hold the compiled policies to a real API server, and to Kyverno running in it (G649).

For each policy of kyverno/policies (release-1.19) that kube-noob compiles, with the objects of its own tests:

1. the compiled ValidatingAdmissionPolicies are applied, bound with `Warn`, and each object is created with
   `--dry-run=server`: the API server says which compiled rules refuse it;
2. kube-noob decides the same compiled rules on the object as the API server stored it (defaults filled in) and on the
   manifest as it was written. The first must be the same answer; the second shows what the defaults change;
3. with `--kyverno` (Kyverno 1.19 is installed), the legacy policy itself is applied with `Enforce` and the same objects
   are created: Kyverno's own webhook says whether it refuses. A compiled rule set that lets through what Kyverno
   refuses fails the run.

Usage: python scripts/kyverno_kind_test.py --library <kyverno/policies at release-1.19> [--only TEXT] [--kyverno]
       (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import yaml

from kube_noob import kyverno_compile as kc
from kube_noob import vap
from kube_noob.goyaml import GoLoader

Obj = dict[str, Any]
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
MARK = "kn-kyverno-marker"


OPERATIONS = ("CREATE", "UPDATE", "DELETE")


def kubectl(*args: str, stdin: str | None = None) -> tuple[int, str, str]:
    p = subprocess.run([KUBECTL, *args], input=stdin, capture_output=True, text=True, timeout=180, check=False)
    return p.returncode, p.stdout, p.stderr


def load(path: Path) -> list[Obj]:
    try:
        return [d for d in yaml.load_all(path.read_text(encoding="utf-8"), Loader=GoLoader) if isinstance(d, dict)]
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return []


def marker(serial: int) -> list[Obj]:
    name = f"{MARK}-{serial}"
    spec = {
        "failurePolicy": "Fail", "validations": [{"expression": "false", "message": name}],
        "matchConditions": [{"name": "only-the-marker", "expression": f"object.metadata.name == '{name}'"}],
        "matchConstraints": {"resourceRules": [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"],
        }]},
    }  # fmt: skip
    return [
        {"apiVersion": kc.ADMISSION, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name}, "spec": spec},
        {"apiVersion": kc.ADMISSION, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": name},
         "spec": {"policyName": name, "validationActions": ["Warn"]}},
    ]  # fmt: skip


def in_effect(serial: int) -> bool:
    name = f"{MARK}-{serial}"
    probe = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": "default"}}
    for _ in range(240):
        _, _, err = kubectl("create", "--dry-run=server", "-f", "-", stdin=json.dumps(probe))
        if name in err:
            time.sleep(1.0)  # the marker is applied last; the policies before it get a moment more
            return True
        time.sleep(0.25)
    return False


def warned(err: str) -> set[str]:
    """The policies the API server says refused, from the warnings of one request."""
    out = set()
    for line in err.splitlines():
        if line.startswith("Warning: Validation failed for ValidatingAdmissionPolicy '"):
            out.add(line.split("'")[1])
    return out


def namespace_of(o: Obj) -> str:
    return str((o.get("metadata") or {}).get("namespace") or "")


def one_policy(policy_path: Path, objects: list[Obj], args: argparse.Namespace, serial: int, t: Counter[str],
               listed: list[Any]) -> None:  # fmt: skip
    for policy in load(policy_path):
        if policy.get("kind") != "ClusterPolicy":
            continue
        name = str((policy.get("metadata") or {}).get("name"))
        enforced = copy.deepcopy(policy)
        enforced["spec"]["validationFailureAction"] = "Enforce"
        for rule in enforced["spec"].get("rules") or []:
            (rule.get("validate") or {}).pop("failureAction", None)
        compiled = [c for c in kc.compile_policy(enforced) if c.objects]
        refused = [c for c in kc.compile_policy(enforced) if not c.objects]
        if not compiled:
            continue
        t["policies"] += 1
        t["rules compiled"] += len(compiled)
        t["rules not compiled"] += len(refused)
        applied: list[Obj] = []
        for c in compiled:
            for made in copy.deepcopy(c.objects):
                if made["kind"].endswith("Binding"):
                    made["spec"]["validationActions"] = ["Warn"]
                applied.append(made)
        applied += marker(serial)
        code, _, err = kubectl(
            "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": applied})
        )
        if code:
            t["policies the API server did not take"] += 1
            listed.append(["NOT TAKEN", name, err.strip()[-400:]])
            kubectl(
                "delete",
                "-f",
                "-",
                "--ignore-not-found",
                stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": applied}),
            )
            continue
        if not in_effect(serial):
            raise RuntimeError(f"the policies of {name} never took effect")
        mine = {c.name: c for c in compiled}
        answers: list[tuple[Obj, Obj | None, set[str]]] = []
        for o in objects:
            if namespace_of(o):
                kubectl("create", "namespace", namespace_of(o))
            code, out, err = kubectl("create", "--dry-run=server", "-o", "json", "-f", "-", stdin=json.dumps(o))
            if code:
                t["objects the API server does not take at all"] += 1
                continue
            stored = json.loads(out)
            said = warned(err) & set(mine)
            answers.append((o, stored, said))
            space = None
            if namespace_of(stored):
                _, ns, _ = kubectl("get", "namespace", namespace_of(stored), "-o", "json")
                space = json.loads(ns) if ns.strip() else None
            user = {"username": "kubernetes-admin", "groups": ["system:masters", "system:authenticated"]}
            for cname, c in mine.items():
                t["pairs on the API server"] += 1
                server = "refused" if cname in said else "let through"
                d = vap.decide(
                    c.objects[0], c.objects[1:2], vap.Request(stored, namespace=space, user=user, dry_run=True)
                )
                here = {"denied": "refused", "allowed": "let through", "not-matched": "let through"}.get(
                    d.outcome, d.outcome
                )
                if here != server:
                    t["DIFFERENT from the API server"] += 1
                    why = "; ".join([*(v.message for v in d.violations), *d.unknown])[:300]
                    listed.append(["DIFFERENT", cname, o["kind"] + "/" + o["metadata"]["name"], server, here, why])
                written = vap.decide(c.objects[0], c.objects[1:2], vap.Request(o, namespace=space, user=user))
                as_written = {"denied": "refused", "allowed": "let through", "not-matched": "let through"}.get(
                    written.outcome, written.outcome)  # fmt: skip
                if as_written != server:
                    t[f"the manifest alone says {as_written} where the server says {server}"] += 1
                    listed.append(["DEFAULTS", cname, o["kind"] + "/" + o["metadata"]["name"], server, as_written])
        kubectl("delete", "-f", "-", "--ignore-not-found", "--wait=false",
                stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": applied}))  # fmt: skip
        if not args.kyverno:
            continue
        # Kyverno itself, enforcing the policy as written: does its webhook refuse the same objects?
        enforced["spec"]["background"] = False
        code, _, err = kubectl("apply", "-f", "-", stdin=json.dumps(enforced))
        if code:
            t["policies Kyverno did not take"] += 1
            listed.append(["KYVERNO DID NOT TAKE", name, err.strip()[-300:]])
            continue
        kubectl("wait", "--for=condition=Ready", f"clusterpolicy/{name}", "--timeout=120s")
        time.sleep(2)
        for o, _, said in answers:
            code, _, err = kubectl("create", "--dry-run=server", "-f", "-", stdin=json.dumps(o))
            kyverno = (
                "refused" if code and "admission webhook" in err and "denied the request" in err else "let through"
            )
            compiled_says = "refused" if said else "let through"
            # A rule that was not compiled may be what refuses: only a refusal by a compiled rule can be compared.
            by_compiled = any(f"{c.rule}:" in err or f"{c.source}:" in err for c in compiled)
            t["pairs against Kyverno in the cluster"] += 1
            t[f"pairs Kyverno in the cluster {kyverno}"] += 1
            if kyverno == compiled_says:
                t["same as Kyverno in the cluster"] += 1
            elif kyverno == "refused" and not by_compiled:
                t["refused by Kyverno through a rule that is not compiled"] += 1
            elif kyverno == "refused":
                t["LET THROUGH where Kyverno refuses"] += 1
                listed.append(["LET THROUGH", name, o["kind"] + "/" + o["metadata"]["name"], err.strip()[-300:]])
            else:
                t["refused where Kyverno lets through"] += 1
                listed.append(["REFUSED MORE", name, o["kind"] + "/" + o["metadata"]["name"], sorted(said)])
        kubectl("delete", "clusterpolicy", name, "--ignore-not-found", "--wait=true")


PROBES = {
    "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "probes.kn.test"},
    "spec": {
        "group": "kn.test", "scope": "Namespaced", "names": {"plural": "probes", "singular": "probe", "kind": "Probe"},
        "versions": [{
            "name": "v1", "served": True, "storage": True,
            "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}},
        }],
    },
}  # fmt: skip


def as_stored(policy: Obj) -> dict[str, Any]:
    """The rules with a pattern that has a null in it, compiled as `kubectl apply` stores them: without those keys. The
    compiled rule holds an object to both readings, so where it refuses more than Kyverno does, this one must not."""
    from kube_noob.kyverno_patterns import _null_keys, _without_nulls

    def plain(part: Any) -> Any:
        if not isinstance(part, dict):
            return part
        out = {k: _without_nulls(v) if k in {"pattern", "anyPattern"} else v for k, v in part.items()}
        if isinstance(part.get("foreach"), list):
            out["foreach"] = [plain(loop) for loop in part["foreach"]]
        return out

    rules = [{**r, "validate": plain(r.get("validate"))} for r in policy["spec"]["rules"] if _null_keys(r["validate"])]
    if not rules:
        return {}
    other = {**policy, "spec": {**policy["spec"], "rules": rules}}
    return {c.rule: c for c in kc.compile_policy(other, plurals={"Probe": "probes"}) if c.objects}


#: A policy that refuses one name, to see whether Kyverno's webhook is there and has read its policies.
CANARY = {
    "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "kn-canary"},
    "spec": {
        "validationFailureAction": "Enforce", "background": False,
        "rules": [{"name": "canary",
                   "match": {"any": [{"resources": {"kinds": ["ConfigMap"], "names": ["kn-canary"]}}]},
                   "validate": {"message": "the canary", "deny": {}}}],
    },
}  # fmt: skip


#: So many rounds may be lost to deaths of Kyverno's own, of the fifty that CI asks
MOST_LOST = 5


def enforcing() -> bool:
    asked = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "kn-canary", "namespace": "default"}}
    code, _, err = kubectl("create", "--dry-run=server", "-f", "-", stdin=json.dumps(asked))
    return bool(code) and "the canary" in err


def last_end() -> tuple[int, str, str]:
    """How often Kyverno's admission controller started anew, when it last ended, and of what: "OOMKilled", the Go panic
    it wrote, or "" for anything else."""
    _, out, _ = kubectl("get", "pods", "-n", "kyverno", "-l", "app.kubernetes.io/component=admission-controller", "-o",
                        "json")  # fmt: skip
    held = [c for p in json.loads(out or "{}").get("items") or [] for c in p["status"].get("containerStatuses") or []]
    ends = [
        end for c in held for part in ("state", "lastState") if (end := (c.get(part) or {}).get("terminated") or {})
    ]
    last = max(ends, key=lambda e: str(e.get("finishedAt")), default={})
    why = "OOMKilled" if last.get("reason") == "OOMKilled" else ""
    if last and not why:
        _, out, _ = kubectl("logs", "-n", "kyverno", "deploy/kyverno-admission-controller", "-c", "kyverno",
                            "--previous", "--tail=20000")  # fmt: skip
        why = next((x.strip()[:300] for x in out.splitlines() if x.startswith(("panic:", "fatal error:"))), "")
    return sum(int(c["restartCount"]) for c in held), str(last.get("finishedAt") or ""), why


def wait_for_kyverno() -> None:
    end = time.monotonic() + 420  # after some crashes the kubelet waits up to five minutes before a new start
    while not enforcing():
        if time.monotonic() > end:
            raise RuntimeError("Kyverno in the cluster refuses nothing: its webhook is not there")
        time.sleep(3)


LOST = "rounds left out because Kyverno did not live through them"


def undisturbed(ask: Callable[[Counter[str], list[Any]], None], t: Counter[str], listed: list[Any]) -> None:
    """One round, asked while Kyverno's webhook was up from its beginning to its end. A Kyverno that starts anew takes
    its webhooks out and lets every request through meanwhile, and that is no answer to compare with.

    With some made-up rules Kyverno itself runs out of memory or panics, each time they are asked about. When it ends in
    the same way twice in one round there is no answer of its to be had: the round is counted, listed with the reason
    and left out. Any other end of Kyverno still ends the run, and so do more than a few such rounds."""
    kubectl("apply", "-f", "-", stdin=json.dumps(CANARY))
    died = ""
    for _ in range(3):
        wait_for_kyverno()
        before = last_end()[:2]
        mine: Counter[str] = Counter()
        rows: list[Any] = []
        ask(mine, rows)
        alive = enforcing()
        after = last_end()
        if alive and after[:2] == before:
            t.update(mine)
            listed.extend(rows)
            return
        t["rounds asked again because Kyverno had started anew in them"] += 1
        last, died = died, after[2] if after[:2] != before else ""
        if died and died == last:
            t[LOST] += 1
            listed.append(["KYVERNO DIED", repr(ask), died])
            print(f"  left out, Kyverno died twice of it: {ask!r}: {died}", file=sys.stderr, flush=True)
            if t[LOST] > MOST_LOST:
                raise RuntimeError(f"Kyverno did not live through {t[LOST]} rounds, the last time: {died}")
            wait_for_kyverno()
            _, out, _ = kubectl("get", "clusterpolicies", "-o", "name")
            for name in (n for n in out.split() if "/made-up-" in n):  # or the next round dies of them too
                kubectl("delete", name, "--ignore-not-found", "--wait=true")
            kubectl("delete", "probes.kn.test", "--all", "-n", "default", "--wait=true")
            return
    raise RuntimeError(f"Kyverno in the cluster started anew in three rounds one after the other: {last_end()}")


def one_made_up(parity: Any, seed: int, t: Counter[str], listed: list[Any]) -> None:
    """One round: a policy of 16 rules, and 40 objects."""
    make = parity.Maker(seed, "=,X,<,(),(),^,plain")
    rules = []
    for i in range(16):
        body = make.pattern()
        while not isinstance(body, dict):
            body = make.pattern()
        rules.append({"name": f"r{i}", "match": {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]},
                      "validate": {"message": "made up", "pattern": body}})  # fmt: skip
    name = f"made-up-{seed}"
    policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name},
              "spec": {"validationFailureAction": "Enforce", "background": False, "rules": rules}}  # fmt: skip
    objects = [{"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": {"name": f"o{i}", "namespace": "default"},
                **{k: make.value(1) for k in make.r.sample(parity.KEYS, make.r.randint(0, 4))}}
               for i in range(40)]  # fmt: skip
    compiled = {c.rule: c for c in kc.compile_policy(policy, plurals={"Probe": "probes"})}
    stored = as_stored(policy)
    code, _, err = kubectl("apply", "-f", "-", stdin=json.dumps(policy))
    if code:
        t["made-up policies Kyverno did not take"] += 1
        listed.append(["KYVERNO DID NOT TAKE", name, err.strip()[-300:]])
        return
    kubectl("wait", "--for=condition=Ready", f"clusterpolicy/{name}", "--timeout=120s")
    time.sleep(3)
    for o in objects:
        code, _, err = kubectl("create", "--dry-run=server", "-f", "-", stdin=json.dumps(o))
        if code and "denied the request" not in err:
            t["made-up objects the API server does not take at all"] += 1
            continue
        refused = dict(re.findall(r"^\s+(r\d+):\s*(.*)", err, re.MULTILINE)) if code else {}
        for rule, c in compiled.items():
            if not c.objects:
                continue
            word, why = kc.status(c, vap.Request(o))
            mine = word in {"fail", "error"}
            t["made-up pairs against Kyverno in the cluster"] += 1
            t["made-up pairs Kyverno in the cluster " + ("refused" if rule in refused else "let through")] += 1
            row = [name, json.dumps(next(r for r in rules if r["name"] == rule)["validate"]["pattern"]),
                   json.dumps({k: v for k, v in o.items() if k not in {"apiVersion", "kind", "metadata"}}),
                   f"refused: {refused[rule][:300]}" if rule in refused else "let through", word, why[:160]]  # fmt: skip
            if word == "undetermined":
                # kube-noob's own reader does not follow the value; it says so and decides nothing.
                t["made-up pairs kube-noob's reader does not follow"] += 1
                listed.append(["NOT FOLLOWED", *row])
            elif mine == (rule in refused):
                t["made-up pairs the same as Kyverno in the cluster"] += 1
            elif rule in refused:
                t["LET THROUGH where Kyverno refuses"] += 1
                listed.append(["LET THROUGH", *row])
            elif "cannot tell" in why or "conversion error" in why or "overflow" in why:
                t["made-up pairs refused because a value cannot be told"] += 1
            elif rule in stored and kc.status(stored[rule], vap.Request(o))[0] not in {"fail", "error"}:
                t["made-up pairs refused by a key that is null, which kubectl apply left out"] += 1
            else:
                t["made-up pairs refused where Kyverno lets through"] += 1
                listed.append(["REFUSED MORE", *row])
    kubectl("delete", "clusterpolicy", name, "--ignore-not-found", "--wait=true")


def made_up(rounds: int, seed: int, t: Counter[str], listed: list[Any]) -> None:
    """Made-up rules on made-up objects, decided by Kyverno's webhook: here a whole number is an integer, which
    Kyverno's command line never shows. A refusal names every rule that failed, so each rule can be compared."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("kyverno_parity", Path(__file__).with_name("kyverno_parity.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("scripts/kyverno_parity.py is not beside this script")
    parity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parity)
    kubectl("apply", "-f", "-", stdin=json.dumps(PROBES))
    kubectl("wait", "--for=condition=Established", "crd/probes.kn.test", "--timeout=60s")
    for n in range(rounds):
        undisturbed(partial(one_made_up, parity, seed + n), t, listed)


def one_made_up_conditions(parity: Any, seed: int, t: Counter[str], listed: list[Any]) -> None:
    """One round: eight policies of two rules, and the requests they are asked about."""
    make, patterns = parity.Conditions(seed, old=0.25), parity.Maker(seed, "=,X,<,(),^,plain")
    objects: list[Obj] = [
        {
            "apiVersion": "kn.test/v1", "kind": "Probe", "metadata": {"name": f"o{i}", "namespace": "default"},
            **{k: patterns.value(1) for k in patterns.r.sample(parity.KEYS, patterns.r.randint(0, 4))},
        }
        for i in range(40)
    ]  # fmt: skip
    make.held = parity.held_by(objects)
    rules = [make.rule(f"r{i}", patterns) for i in range(16)]
    for i in range(0, len(rules), 5):
        rules[i]["validate"]["failureAction"] = "Audit"
    policies: list[Obj] = [{"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy",
                 "metadata": {"name": f"made-up-c{seed}-{i // 2}"},
                 "spec": {"validationFailureAction": "Enforce", "background": False, "rules": rules[i : i + 2]}}
                for i in range(0, len(rules), 2)]  # fmt: skip
    there: list[Obj] = []
    for i, o in enumerate(objects[:8]):
        old = {**o, "metadata": {"name": f"there{i}", "namespace": "default"}}
        code, _, _ = kubectl("create", "-f", "-", stdin=json.dumps(old))
        there += [] if code else [old]
    requests: list[tuple[str, Obj | None, Obj | None]] = [("CREATE", o, None) for o in objects]
    for old, other in zip(there, reversed(objects), strict=False):
        requests += [("UPDATE", old, old), ("UPDATE", {**other, "metadata": old["metadata"]}, old)]
        requests += [("DELETE", None, old)]
    taken: dict[str, Any] = {}
    stored: dict[str, Any] = {}
    for policy in policies:
        stored.update(as_stored(policy))
        name = policy["metadata"]["name"]
        code, _, err = kubectl("apply", "-f", "-", stdin=json.dumps(policy))
        if code:
            t["made-up policies with conditions Kyverno did not take"] += 1
            continue
        for c in kc.compile_policy(policy, plurals={"Probe": "probes"}):
            taken[c.rule] = (c, next(r for r in policy["spec"]["rules"] if r["name"] == c.rule))
            if c.objects:
                # The API server checks the types of an expression when it stores it; kube-noob has no such check.
                made = json.dumps({"apiVersion": "v1", "kind": "List", "items": c.objects})
                code, _, err = kubectl("create", "--dry-run=server", "-f", "-", stdin=made)
                t["made-up rules with conditions offered to the API server"] += 1
                if code:
                    t["DIFFERENT from the API server"] += 1
                    listed.append(["NOT TAKEN BY THE API SERVER", c.rule, json.dumps(taken[c.rule][1]), err[-400:]])
        kubectl("wait", "--for=condition=Ready", f"clusterpolicy/{name}", "--timeout=120s")
    time.sleep(3)
    for operation, new, was in requests:
        if was is not None and operation == "DELETE":
            asked = ["delete", "--dry-run=server", "probes.kn.test", str(was["metadata"]["name"])]
            code, _, err = kubectl(*asked, "-n", "default")
        else:
            verb = "create" if operation == "CREATE" else "replace"
            code, _, err = kubectl(verb, "--dry-run=server", "-f", "-", stdin=json.dumps(new))
        if code and "denied the request" not in err:
            t["made-up objects the API server does not take at all"] += 1
            continue
        t[f"made-up requests with conditions: {operation}"] += 1
        t[f"made-up requests with conditions Kyverno refused: {operation}"] += bool(code)
        refused = dict(re.findall(r"^\s+(r\d+):\s*(.*)", err, re.MULTILINE)) if code else {}
        for rule, (c, written) in taken.items():
            if not c.objects:
                continue
            word, why, mine = answered(c, vap.Request(new, old=was, operation=operation))
            t["made-up condition pairs against Kyverno in the cluster"] += 1
            t[
                "made-up condition pairs Kyverno in the cluster " + ("refused" if rule in refused else "let through")
            ] += 1
            shown = {k: written[k] for k in ("preconditions", "validate") if k in written}
            about = [{k: v for k, v in (x or {}).items() if k in parity.KEYS} for x in (new, was)]
            row = [f"seed {seed}", rule, json.dumps(shown), operation, json.dumps(about),
                   f"refused: {refused[rule][:300]}" if rule in refused else "let through", word, why[:160]]  # fmt: skip
            if word == "undetermined":
                t["made-up condition pairs kube-noob's reader does not follow"] += 1
                listed.append(["NOT FOLLOWED", *row])
            elif mine == (rule in refused):
                t["made-up condition pairs the same as Kyverno in the cluster"] += 1
            elif rule in refused:
                t["LET THROUGH where Kyverno refuses"] += 1
                listed.append(["LET THROUGH", *row])
            elif "cannot tell" in why or (operation == "UPDATE" and "anchor" in json.dumps(was)):
                # The second: an old object with the words Kyverno tells a skip by is taken not to have failed.
                t["made-up condition pairs refused because a value cannot be told"] += 1
            elif rule in stored and not answered(stored[rule], vap.Request(new, old=was, operation=operation))[2]:
                t["made-up condition pairs refused by a key that is null, which kubectl apply left out"] += 1
            else:
                t["made-up pairs refused where Kyverno lets through"] += 1
                listed.append(["REFUSED MORE", *row])
    for policy in policies:
        kubectl("delete", "clusterpolicy", policy["metadata"]["name"], "--ignore-not-found", "--wait=true")
    for old in there:
        kubectl("delete", "probes.kn.test", str(old["metadata"]["name"]), "-n", "default", "--wait=true")


def made_up_conditions(rounds: int, seed: int, t: Counter[str], listed: list[Any]) -> None:
    """Made-up rules with preconditions and deny conditions, decided by Kyverno's webhook.

    Two rules to a policy, so that half of them are not the first rule of theirs: by Kyverno's source the webhook
    holds the numbers of an object differently for a first rule and for the ones after it. Some of the rules only
    audit. A policy Kyverno's own check does not take is counted and left out, with both of its rules.

    Forty objects are made, and eight that were there before any policy are updated, to themselves and to something
    else, and deleted: all as a server dry run, which goes through admission and changes nothing."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("kyverno_parity", Path(__file__).with_name("kyverno_parity.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("scripts/kyverno_parity.py is not beside this script")
    parity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parity)
    kubectl("apply", "-f", "-", stdin=json.dumps(PROBES))
    kubectl("wait", "--for=condition=Established", "crd/probes.kn.test", "--timeout=60s")
    for n in range(rounds):
        undisturbed(partial(one_made_up_conditions, parity, seed + n), t, listed)


SPACE = "kn-pss"


def storable(o: Obj) -> Obj:
    """A made-up object with what an API server asks of one beside the fields the standards are about."""
    o = copy.deepcopy(o)
    o["metadata"]["namespace"] = SPACE
    kind, spec = o["kind"], o["spec"]
    if kind == "Service":
        return o
    labels = {"app": "a"}
    holder = spec["jobTemplate"]["spec"] if kind == "CronJob" else spec
    pod = spec if kind == "Pod" else holder["template"]["spec"]
    if kind != "Pod":
        holder["template"].setdefault("metadata", {})["labels"] = labels
    if kind in {"Job", "CronJob"}:
        pod["restartPolicy"] = "Never"
    elif kind != "Pod":
        spec["selector"] = labels if kind == "ReplicationController" else {"matchLabels": labels}
    if kind == "Deployment":
        spec["replicas"] = 0
    pod.pop("ephemeralContainers", None)  # an API server takes them only for a pod that is there
    containers = [c for where in ("initContainers", "containers") for c in pod.get(where) or []]
    contexts = [x["securityContext"] for x in [pod, *containers] if isinstance(x.get("securityContext"), dict)]
    if (pod.get("os") or {}).get("name") == "windows":
        for x in contexts:
            for key in set(x) - {"runAsNonRoot", "windowsOptions"}:
                del x[key]
        for key in ("hostPID", "hostIPC", "hostUsers"):
            pod.pop(key, None)
    for x in contexts:
        if x.get("privileged"):
            x["allowPrivilegeEscalation"] = True
        for key in ("seccompProfile", "appArmorProfile"):
            if key in x and x[key]["type"] not in {"Localhost", "RuntimeDefault"}:
                x[key]["type"] = "Unconfined"
            if key in x and x[key]["type"] == "Localhost":
                x[key]["localhostProfile"] = "a"
        if x.get("procMount") == "":
            del x["procMount"]
        if x.get("procMount") == "Unmasked":
            pod["hostUsers"] = False
        if (x.get("windowsOptions") or {}).get("hostProcess"):
            pod["hostNetwork"] = True
    used: set[int] = set()
    for c in containers:
        c["ports"] = [p for p in c.get("ports") or [] if p["hostPort"] not in used]
        for port in c["ports"]:
            port["containerPort"] = port["hostPort"] or port["containerPort"]
            used.add(port["hostPort"])
    for c in pod.get("initContainers") or []:
        c.pop("lifecycle", None)
    for about in (o, holder.get("template") or {}, spec.get("jobTemplate") or {}):
        notes = (about.get("metadata") or {}).get("annotations") or {}
        for key in list(notes):
            if key.rpartition("/")[2] not in {c["name"] for c in containers} or "seccomp" in key:
                del notes[key]
    return o


def made_up_standards(rounds: int, seed: int, t: Counter[str], listed: list[Any]) -> None:
    """Made-up podSecurity rules, compiled and stored on the API server, which also checks the types in them. Pods and
    what makes pods are then created, Deployments updated and ephemeral containers added, all as a server dry run, and
    kube-noob has to give the same answer for the object as the server has it, in the same words."""
    import importlib.util
    import re

    spec = importlib.util.spec_from_file_location("kyverno_parity", Path(__file__).with_name("kyverno_parity.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("scripts/kyverno_parity.py is not beside this script")
    parity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parity)
    kubectl("create", "namespace", SPACE)
    for _ in range(60):  # no pod is taken before the namespace has its account
        if not kubectl("get", "serviceaccount", "default", "-n", SPACE)[0]:
            break
        time.sleep(0.5)
    _, out, _ = kubectl("get", "namespace", SPACE, "-o", "json")
    space = json.loads(out)
    for n in range(rounds):
        make = parity.Pods(seed + n)
        compiled: dict[str, kc.Compiled] = {}
        applied: list[Obj] = []
        for i, policy in enumerate(make.policies(8)):
            policy["metadata"]["name"] = f"{SPACE}-{seed + n}-{i}"
            policy["spec"]["validationFailureAction"] = "Enforce"
            policy["spec"]["rules"][0]["validate"].pop("failureAction", None)
            for c in kc.compile_policy(policy):
                t["podSecurity rules compiled" if c.objects else "podSecurity rules not compiled"] += 1
                for made in copy.deepcopy(c.objects):
                    if made["kind"].endswith("Binding"):
                        made["spec"]["validationActions"] = ["Warn"]
                        only = {"matchLabels": {"kubernetes.io/metadata.name": SPACE}}
                        made["spec"]["matchResources"] = {"namespaceSelector": only}
                    applied.append(made)
                if c.objects:
                    compiled[c.name] = c
        requests: list[tuple[str, Obj, Obj | None]] = []
        there: list[Obj] = []
        objects = [storable(o) for o in make.objects(45, odd=0)]
        for o in objects:
            if o["kind"] in {"Deployment", "Pod"} and sum(x["kind"] == o["kind"] for x in there) < 4:
                old = copy.deepcopy(o)
                old["metadata"]["name"] = f"there-{o['metadata']['name']}"
                if old["kind"] == "Pod":  # some of these ask for the whole node: none is ever to run on one
                    old["spec"]["nodeSelector"] = {"kube-noob.io/nowhere": "true"}
                code, out, _ = kubectl("create", "-o", "json", "-f", "-", stdin=json.dumps(old))
                if not code:
                    there.append(json.loads(out))
                    del there[-1]["metadata"]["resourceVersion"]  # its status goes on changing
        requests += [("CREATE", o, None) for o in objects]
        specs = [o["spec"] for o in objects if o["kind"] == "Deployment"]
        for old in there:
            if old["kind"] == "Deployment":
                requests += [("UPDATE", {**old, "spec": other}, old) for other in [old["spec"], *specs[:3]]]
                continue
            some, _ = make.pod()
            added = [{**c, "name": f"added{i}"} for i, c in enumerate(make._containers(some)) if not c.get("ports")]
            for c in added:
                c.pop("bare", None)
            requests.append(("UPDATE", {**old, "spec": {**old["spec"], "ephemeralContainers": added[:2]}}, old))
        applied += marker(seed + n)
        whole = json.dumps({"apiVersion": "v1", "kind": "List", "items": applied})
        code, _, err = kubectl("apply", "-f", "-", stdin=whole)
        if code:
            t["DIFFERENT from the API server"] += 1
            listed.append(["NOT TAKEN", f"seed {seed + n}", err.strip()[-600:]])
        elif not in_effect(seed + n):
            raise RuntimeError("the podSecurity policies never took effect")
        for operation, o, was in requests if not code else ():
            if was is not None and o["kind"] == "Pod":
                at = f"/api/v1/namespaces/{SPACE}/pods/{o['metadata']['name']}/ephemeralcontainers?dryRun=All"
                asked = ["replace", "--raw", at, "-f", "-"]
            else:
                verb = "create" if operation == "CREATE" else "replace"
                asked = [verb, "--dry-run=server", "-o", "json", "-f", "-"]
            failed, out, err = kubectl(*asked, stdin=json.dumps(o))
            if failed:
                t["made-up pods the API server does not take at all"] += 1
                continue
            part = "ephemeralcontainers" if "--raw" in asked else ""
            user = {"username": "admin", "groups": ["system:masters", "system:authenticated"]}
            req = vap.Request(json.loads(out), old=was, operation=operation, subresource=part, namespace=space,
                              user=user, dry_run=True)  # fmt: skip
            told = r"^Warning: Validation failed for ValidatingAdmissionPolicy '(\S+)' with binding '\S+': (.*)$"
            said = dict(re.findall(told, err, re.MULTILINE))
            for name, c in compiled.items():
                d = vap.decide(c.objects[0], c.objects[1:2], req)
                server = "refused" if name in said else "let through"
                here = {"denied": "refused", "allowed": "let through", "not-matched": "let through"}.get(
                    d.outcome, d.outcome
                )
                what = f"{operation} of ephemeral containers" if part else operation
                t["podSecurity pairs on the API server"] += 1
                t[f"podSecurity pairs on the API server: {what}, {server}"] += 1
                words = "; ".join(v.message for v in d.violations)
                if here != server or (name in said and said[name].strip() != words):
                    t["DIFFERENT from the API server"] += 1
                    listed.append(["DIFFERENT", name, operation, json.dumps(o["spec"]), server, said.get(name), here,
                                   words, d.unknown])  # fmt: skip
        kubectl("delete", "-f", "-", "--ignore-not-found", "--wait=false", stdin=whole)
        for old in there:
            kubectl("delete", old["kind"].lower(), old["metadata"]["name"], "-n", SPACE, "--wait=false", "--force",
                    "--grace-period=0")  # fmt: skip
    kubectl("delete", "namespace", SPACE, "--wait=false")


def answered(c: Any, req: vap.Request) -> tuple[str, str, bool]:
    """Kyverno's word for what a compiled rule makes of a request, why, and whether its objects refuse it."""
    word, why = kc.status(c, req)
    policies = [o for o in c.objects if o["kind"] == "ValidatingAdmissionPolicy"]
    bindings = [o for o in c.objects if o["kind"] == "ValidatingAdmissionPolicyBinding"]
    outcome = vap.decide_all(policies, bindings, req).outcome
    return ("undetermined" if outcome == "undetermined" else word), why, outcome == "denied"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--library", required=True, type=Path)
    ap.add_argument("--only", action="append", default=[], help="only policies whose path has this text (repeatable)")
    ap.add_argument("--kyverno", action="store_true", help="Kyverno 1.19 runs in the cluster: ask it too")
    ap.add_argument("--made-up", type=int, default=0, help="with --kyverno: rounds of 16 made-up rules on 40 objects")
    ap.add_argument("--made-up-conditions", type=int, default=0,
                    help="with --kyverno: rounds of 16 made-up rules with conditions on 40 objects")  # fmt: skip
    ap.add_argument("--made-up-standards", type=int, default=0,
                    help="rounds of 8 made-up podSecurity rules, on the API server alone")  # fmt: skip
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    t: Counter[str] = Counter()
    listed: list[Any] = []
    tests = sorted(args.library.glob("**/.kyverno-test/kyverno-test.yaml"))
    for serial, test in enumerate(tests):
        if args.only and not any(text in str(test) for text in args.only):
            continue
        spec = (load(test) or [{}])[0]
        here = test.parent
        objects = [o for r in spec.get("resources") or [] for o in load(here / str(r))
                   if o.get("kind") and (o.get("metadata") or {}).get("name")]  # fmt: skip
        for said in spec.get("policies") or []:
            one_policy((here / str(said)).resolve(), objects, args, serial, t, listed)
        print(f"  {test.parent.parent.name}: {dict(t)}", file=sys.stderr, flush=True)
    if args.kyverno and args.made_up:
        made_up(args.made_up, args.seed, t, listed)
    if args.kyverno and args.made_up_conditions:
        made_up_conditions(args.made_up_conditions, args.seed, t, listed)
    if args.made_up_standards:
        made_up_standards(args.made_up_standards, args.seed, t, listed)
    for k in sorted(t):
        print(f"{t[k]:7d}  {k}")
    for row in listed[:60]:
        print(row)
    if args.json:
        args.json.write_text(json.dumps({"totals": dict(t), "listed": listed}, indent=1) + "\n", encoding="utf-8")
    wrong = t["DIFFERENT from the API server"] or t["LET THROUGH where Kyverno refuses"]
    wrong = wrong or t["refused where Kyverno lets through"] or t["made-up pairs refused where Kyverno lets through"]
    # A run that compared nothing, or in which one side never said no or never said yes, has shown nothing.
    needed = ["pairs on the API server"]
    if args.kyverno:
        needed += ["pairs Kyverno in the cluster refused", "pairs Kyverno in the cluster let through"]
    if args.kyverno and args.made_up:
        needed += ["made-up pairs Kyverno in the cluster refused", "made-up pairs Kyverno in the cluster let through"]
    if args.kyverno and args.made_up_conditions:
        needed += ["made-up condition pairs Kyverno in the cluster refused",
                   "made-up condition pairs Kyverno in the cluster let through",
                   *(f"made-up requests with conditions Kyverno refused: {op}" for op in OPERATIONS)]  # fmt: skip
    if args.made_up_standards:
        needed += [f"podSecurity pairs on the API server: {what}"
                   for what in ("CREATE, refused", "CREATE, let through", "UPDATE, refused", "UPDATE, let through",
                                "UPDATE of ephemeral containers, let through")]  # fmt: skip
    empty = [k for k in needed if t[k] == 0]
    for k in empty:
        print(f"NOTHING COMPARED: 0 {k}")
    return 1 if wrong or empty else 0


if __name__ == "__main__":
    sys.exit(main())
