#!/usr/bin/env python3
"""Hold `kube-noob policy materialize` to Kyverno itself: the same rules, the same triggers, object by object (G658).

Every generate rule of kyverno/policies (release-1.19) and made-up rules are run twice over the same triggers: by the
official Kyverno 1.19 command line (`kyverno apply -o DIR`, which writes what the rule generates), and by
`kube_noob.kyverno_generate.materialize` with Kyverno's own labels on. For each rule and trigger the generated
objects must be the same, labels and all. A trigger gets a uid so that Kyverno's label says whose each object is.

What counts:
- **different**: the two generate different objects, or one generates and the other does not. There must be none.
- **not determined**: kube-noob refuses the rule or the trigger. Listed by reason, never counted as agreement.
- a clone is held to `kyverno test`, which compares what Kyverno generates with a file: the file kube-noob writes
  must pass, and the same file with one value changed must fail (so that the comparison is known to look). A
  cloneList is not held to it: Kyverno's command line does not carry one out.

Exit 1 when anything differs, when nothing was compared, or when fewer than `--min-decided` of the pairs were
decided. `--record FILE` writes rules, triggers and Kyverno's objects for the tests to replay.

Usage:
  git clone --depth 1 --branch release-1.19 https://github.com/kyverno/policies <library>
  python scripts/kyverno_generate_parity.py --kyverno <kyverno 1.19 binary> --library <library> [--fuzz 300]
"""

from __future__ import annotations

import argparse
import copy
import json
import random
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from kube_noob import kyverno_generate as kg
from kube_noob import yamlio
from kube_noob.errors import ManifestError

Obj = dict[str, Any]
UID = kg.PREFIX + "trigger-uid"


def read(text: str) -> list[Obj]:
    """The objects of a YAML text, read as kubectl and Kyverno read it."""
    return [d.data for d in yamlio.load_documents(text, as_kubectl=True) if isinstance(d.data, dict)]


def written(objects: list[Obj]) -> str:
    """One YAML text for both: Kyverno reads the file, and kube-noob reads the same file and not the objects."""
    return "".join("---\n" + yamlio.dump_yaml(o) for o in objects)


def load(path: Path) -> list[Obj]:
    try:
        return read(path.read_text(encoding="utf-8"))
    except (OSError, ManifestError, UnicodeDecodeError):
        return []


def kyverno_apply(kyverno: str, policies: str, triggers: str, exceptions: str = ""
                  ) -> tuple[dict[str, list[Obj]], str]:  # fmt: skip
    """What `kyverno apply -o` writes, by the uid of the trigger each object is labelled with; and what it said.
    It writes the objects of a rule also where its own report says that the rule was skipped, for its preconditions or
    for an exception. The controller generates only for a rule that passes, so those are taken out here."""
    with tempfile.TemporaryDirectory() as tmp:
        p, r, out = Path(tmp) / "p.yaml", Path(tmp) / "r.yaml", Path(tmp) / "out"
        out.mkdir()
        p.write_text(policies, encoding="utf-8")
        r.write_text(triggers, encoding="utf-8")
        more = []
        if exceptions:
            (Path(tmp) / "e.yaml").write_text(exceptions, encoding="utf-8")
            more = ["--exception", str(Path(tmp) / "e.yaml")]
        try:
            run = subprocess.run([kyverno, "apply", str(p), "-r", str(r), "-o", str(out), *more, "--policy-report",
                                  "--output-format", "json"], capture_output=True, text=True, timeout=300,
                                 check=False)  # fmt: skip
        except subprocess.TimeoutExpired:
            return {}, "kyverno apply did not end"
        skipped = set()
        at = run.stdout.find('{"kind"')
        for line in run.stdout[at:].splitlines() if at >= 0 else []:
            for row in json.loads(line).get("results") or [] if line.startswith("{") else []:
                if row["result"] == "skip":
                    skipped |= {(row["rule"], o.get("kind"), o.get("namespace") or "", o.get("name"))
                                for o in row.get("resources") or []}  # fmt: skip
        names = {str(t["metadata"].get("uid")): t["metadata"]["name"] for t in read(triggers)}
        made: dict[str, list[Obj]] = {}
        for f in sorted(out.iterdir()):
            for o in load(f):
                labels = (o.get("metadata") or {}).get("labels") or {}
                whose = [labels.get(f"generate.kyverno.io/{k}") or "" for k in
                         ("rule-name", "trigger-kind", "trigger-namespace")]  # fmt: skip
                if (*whose, names.get(str(labels.get(UID)))) not in skipped:
                    made.setdefault(str(labels.get(UID, "")), []).append(o)
        return made, run.stdout + run.stderr


def canon(objects: list[Obj]) -> list[str]:
    return sorted(json.dumps(o, sort_keys=True) for o in objects)


def with_uids(triggers: list[Obj], prefix: str) -> list[Obj]:
    """Each trigger once (Kyverno's command line takes the last of two with one name), with a uid of its own."""
    out: dict[str, Obj] = {}
    for i, given in enumerate(triggers):
        t = copy.deepcopy(given)
        t.setdefault("metadata", {})["uid"] = f"{prefix}-{i}"
        if t.get("kind") == "Namespace" and t.get("apiVersion") == "v1":
            # The API server labels every Namespace with its name, and kube-noob takes that for said. Kyverno's
            # command line has no API server, so the file says it to both.
            labels = t["metadata"].get("labels")
            t["metadata"]["labels"] = {**(labels if isinstance(labels, dict) else {}),
                                       kg.NAMESPACE_NAME_LABEL: str(t["metadata"].get("name"))}  # fmt: skip
        out.setdefault(kg._where(t), t)
    return list(out.values())


class Tally:
    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.reasons: Counter[str] = Counter()
        self.different: list[str] = []
        self.record: list[Obj] = []
        self.kept: Counter[str] = Counter()  # how many of each sort the record holds
        self.by_rule: Counter[str] = Counter()

    def compare(self, kyverno: str, policy: Obj, triggers: list[Obj], what: str, keep: bool = False,
                exceptions: list[Obj] | None = None) -> None:  # fmt: skip
        policy_text, trigger_text = written([policy]), written(triggers)
        theirs, said = kyverno_apply(kyverno, policy_text, trigger_text, written(exceptions) if exceptions else "")
        (policy,), triggers = read(policy_text), read(trigger_text)  # what the files say, as kube-noob reads them
        if "Policies Skipped" in said or "skipping invalid policy" in said.lower():
            self.counts[f"{what}: Kyverno does not take the policy"] += 1
            self.reasons[f"Kyverno does not take {policy['metadata']['name']}: " + " ".join(said.split())[-160:]] += 1
            return
        report = kg.materialize([policy], kg.FileSource(triggers), kg.Options(
            kyverno_labels=True, exceptions=tuple(exceptions or ())))  # fmt: skip
        rows: dict[tuple[str, str], list[Any]] = {}
        for row in report["rows"]:
            rows.setdefault((row.rule, row.trigger), []).append(row)
        by_trigger: dict[str, list[Any]] = {}
        for t in triggers:
            by_trigger[str(t["metadata"]["uid"])] = [row for (_, where), found in rows.items() for row in found
                                                     if where == kg._where(t)]  # fmt: skip
        for uid, found in by_trigger.items():
            got = theirs.get(uid, [])
            if any(row.outcome == "refused" for row in found):
                self.counts[f"{what}: not determined"] += 1
                for row in found:
                    if row.outcome == "refused":
                        self.reasons[row.reason[:90]] += 1
                continue
            if any(row.reason.startswith("failed to evaluate preconditions")
                   and "foreach" in rule["generate"] for row in found for _, rule in kg._rules([policy])
                   if rule.get("name") == row.rule):  # fmt: skip
                # Kyverno's controller runs a rule only if its preconditions hold (applyGenerate keeps the rules
                # that pass); its command line runs a foreach rule whatever they say. The controller is followed.
                self.counts[
                    f"{what}: not compared, the command line runs foreach also after an error in the preconditions"
                ] += 1
                continue
            if any(row.unwritten for row in found):
                self.counts[f"{what}: not compared, a Secret is not written"] += 1
                continue
            if got and any(
                row.outcome == "error" and any(said in row.reason for said in kg.API_REFUSES) for row in found
            ):
                # `kyverno apply` creates in a client that takes everything; the controller's create is refused.
                self.counts[f"{what}: not compared, the API server would refuse what the command line makes"] += 1
                continue
            mine = [o for row in found if row.outcome == "generated" for o in row.objects]
            if canon(mine) != canon(got):
                self.counts[f"{what}: DIFFERENT"] += 1
                self.different.append(
                    f"{what} {policy['metadata']['name']} trigger {uid}\n    here    {canon(mine)}"[:700]
                    + f"\n    kyverno {canon(got)}"[:700]
                    + f"\n    rows {[(r.rule, r.outcome, r.reason[:200]) for r in found]}"
                )
                continue
            word = "the same objects" if got else "nothing, both"
            self.counts[f"{what}: {word}"] += 1
            if got:
                for row in found:
                    if row.outcome == "generated":
                        self.by_rule[f"{row.policy} / {row.rule}"] += 1
            named = any("PolicyException" in row.reason for row in found)
            if (got or named) and self.kept[what] < (60 if keep else 25):
                self.kept[what] += 1
                trigger = next(t for t in triggers if t["metadata"]["uid"] == uid)
                self.record.append({"policy": policy, "trigger": trigger, "kyverno": got,
                                    **({"exceptions": exceptions} if exceptions else {})})  # fmt: skip


def library(kyverno: str, root: Path, tally: Tally, rnd: random.Random, per_rule: int) -> Counter[str]:
    refused: Counter[str] = Counter()
    rules = 0
    for path in sorted(root.rglob("*.yaml")):
        if any(part.startswith(".") for part in path.relative_to(root).parts) or "-gpol" in str(path):
            continue
        for policy in load(path):
            made = kg._rules([policy])
            if not made:
                continue
            rules += len(made)
            ok = False
            for _, rule in made:
                why = kg.static_refusal(policy, rule)
                if why:
                    refused[f"{why[:110]}"] += 1
                else:
                    ok = True
            if not ok:
                continue
            own = [o for f in sorted(path.parent.glob(".*-test/*.yaml")) for o in load(f)
                   if o.get("kind") not in {"Test", "Values", None} and "generated" not in f.name.lower()
                   and not str(o.get("apiVersion", "")).startswith(("kyverno.io", "chainsaw", "cli.kyverno"))
                   and (o.get("metadata") or {}).get("name")]  # fmt: skip
            kinds = sorted({k for _, rule in made for k in kg._match_kinds(rule)})
            invented = [trigger(rnd, k.rpartition("/")[2]) for k in kinds for _ in range(per_rule)]
            tally.compare(kyverno, policy, with_uids(own + invented, "lib"), "library", keep=True)
    tally.counts["library: generate rules"] = rules
    return refused


NAMES = ["web", "api", "team-a", "prod", "x", "a.b", "db-1", "cache"]
LABELS = [
    {},
    {"app": "web"},
    {"app": "api", "tier": "back"},
    {"env": "prod"},
    {"app": ""},
    {"owner": "ops", "num": "5"},
]


def trigger(rnd: random.Random, kind: str) -> Obj:
    groups = {"Deployment": "apps/v1", "StatefulSet": "apps/v1", "DaemonSet": "apps/v1", "Namespace": "v1",
              "ConfigMap": "v1", "Pod": "v1", "Service": "v1", "Secret": "v1", "ServiceAccount": "v1",
              "VirtualMachineInstance": "kubevirt.io/v1", "PolicyException": "kyverno.io/v2"}  # fmt: skip
    meta: Obj = {"name": rnd.choice(NAMES) + rnd.choice(["", "", "-1", "-2", "-b"])}
    if kind != "Namespace":
        meta["namespace"] = rnd.choice(["shop", "default", "team-a"])
    if rnd.random() < 0.8:
        meta["labels"] = dict(rnd.choice(LABELS))
    if rnd.random() < 0.5:
        meta["annotations"] = rnd.choice([{"note": "hello"}, {"csv": "a,b,c"}, {"note": "", "csv": "x"}])
    o: Obj = {"apiVersion": groups.get(kind, "example.com/v1"), "kind": kind, "metadata": meta}
    if kind in {"Deployment", "StatefulSet"}:
        o["spec"] = {
            "replicas": rnd.choice([1, 3, 2.0, 0]),
            "selector": {"matchLabels": {"app": meta["name"]}},
            "items": rnd.choice([[], ["a", "b"], [{"nm": "p", "port": 80}, {"nm": "q", "port": 443}]]),
        }
    elif kind == "ConfigMap":
        o["data"] = rnd.choice([{}, {"k": "v"}, {"list": "a,b", "num": "3"}])
    elif kind == "Pod":
        o["spec"] = {"containers": [{"name": "c", "image": "nginx:1.27"}]}
    return o


VALUES = [
    "{{request.object.metadata.name}}", "x-{{request.object.metadata.namespace}}", "{{ request.namespace }}",
    "{{ request.object.metadata.labels.app || 'none' }}", "{{ request.object.spec.replicas }}",
    "{{ to_string(request.object.spec.replicas) }}", "{{ request.object.spec.replicas > `2` }}",
    "{{ request.object.metadata.labels }}", "{{ length(request.object.metadata.name) }}",
    "{{ to_upper(request.object.metadata.name) }}", "{{ request.object.metadata.annotations.note }}",
    "{{ request.object.metadata.uid }}", "{{ base64_encode(request.object.metadata.name) }}",
    "{{ sha256(request.object.metadata.name) }}", "{{ replace_all(request.object.metadata.name, '-', '_') }}",
    "{{ request.object.metadata.annotations.csv | split(@, ',') }}", "plain", "\\{{ kept }}", 5, 2.5, True, None,
    "n-{{ request.object.spec.replicas }}-{{request.object.metadata.name}}", "{{ request.operation }}",
    "{{ request.object.spec.items[0].port }}", "{{ request.object.spec.items[*].nm }}", "{{ request.object.kind }}",
    "{{ request.object.metadata.labels.app }}", "{{ join('-', [request.object.metadata.name, 'x']) }}",
    "{{ request.object }}", "{{ request.userInfo.username }}", "{{ request.object.metadata.resourceVersion }}",
    "{{ divide(`7`, request.object.spec.replicas) }}", "{{ request.object.data.num }}", "$(./nope)",
    "{{ request.object.metadata.labels | to_string(@) }}", "{{ sum(`[1,2]`) }}",
]  # fmt: skip
TARGETS = [("v1", "ConfigMap", True), ("networking.k8s.io/v1", "NetworkPolicy", True),
           ("example.com/v1", "Widget", True),
           ("v1", "ServiceAccount", True)]  # fmt: skip
NAME_TEXTS = ["gen-{{request.object.metadata.name}}", "fixed", "{{request.object.metadata.labels.app}}-cfg",
              "{{request.object.metadata.name}}", "a-{{ request.object.spec.replicas }}"]  # fmt: skip
SPACES = [
    "{{request.object.metadata.namespace}}",
    "{{request.namespace}}",
    "default",
    "{{request.object.metadata.name}}",
]
LISTS = ["request.object.spec.items", "request.object.metadata.annotations.csv | split(@, ',')", "`[1, 2]`",
         "request.object.spec.replicas", "keys(request.object.metadata.labels)",
         "request.object.metadata.labels | items(@, 'key', 'value')", "request.object.spec.nope", "`[]`"]  # fmt: skip
ELEMENT_VALUES = ["{{ element }}", "{{ elementIndex }}", "e-{{ elementIndex }}", "{{ element.nm }}",
                  "{{ element.key }}", "{{ element.value }}", "{{ to_string(element) }}",
                  "{{ request.object.metadata.name }}"]  # fmt: skip


def body(rnd: random.Random, values: list[Any]) -> Obj:
    data: Obj = {}
    for _ in range(rnd.randint(1, 4)):
        key = rnd.choice(["a", "b", "c", "d", "nested"])
        value: Any = rnd.choice(values)
        if key == "nested":
            value = {"x": rnd.choice(values), "list": [rnd.choice(values), rnd.choice(values)]}
        data[key] = value
    made: Obj = {"data": data}
    if rnd.random() < 0.4:
        made["metadata"] = {"labels": {"made-by": "rule", "app": rnd.choice(["x", "{{request.object.metadata.name}}"])}}
    if rnd.random() < 0.15:
        made["metadata"] = {"annotations": {"note": str(rnd.choice(values))}, "name": "ignored", "namespace": "ignored"}
    return made


def condition(rnd: random.Random) -> Obj:
    key = rnd.choice(["{{ request.object.metadata.name }}", "{{ request.object.spec.replicas }}",
                      "{{ request.object.metadata.labels.app || '' }}", "{{ request.object.metadata.labels.app }}",
                      "{{ length(request.object.metadata.name) }}", "{{ request.operation }}"])  # fmt: skip
    return {"key": key, "operator": rnd.choice(["Equals", "NotEquals", "GreaterThan", "LessThanOrEquals", "AnyIn"]),
            "value": rnd.choice(["web", "w*", 1, 3, "", "CREATE", ["web"], "3"])}  # fmt: skip


def pattern(rnd: random.Random, values: list[Any], names: list[str]) -> Obj:
    api_version, kind, namespaced = rnd.choice(TARGETS)
    made: Obj = {"apiVersion": api_version, "kind": kind, "name": rnd.choice(names), "data": body(rnd, values)}
    if namespaced:
        made["namespace"] = rnd.choice(SPACES)
    if rnd.random() < 0.03:
        del made["data"]
    return made


def entries(rnd: random.Random, prefix: str, base: str, before: list[str]) -> tuple[list[Obj], list[Any]]:
    """Some variables for a context, and texts that read them."""
    out: list[Obj] = []
    for i in range(rnd.choice([1, 1, 2, 3])):
        name = f"{prefix}{i}"
        said: Obj = {}
        if rnd.random() < 0.5:
            held: Obj = {"k": "{{ " + base + " }}", "l": ["a", "b"]}
            said["value"] = rnd.choice(["a-{{ " + base + " }}", "{{ " + base + " }}", "x", held, ["a", 3], 3,
                                        *(f"{{{{ {b} }}}}" for b in before)])  # fmt: skip
        if "value" not in said or rnd.random() < 0.4:
            said["jmesPath"] = rnd.choice(["k", "l[0]", "@", "length(@)", "[0]"] if "value" in said else [
                base, "request.object.metadata.labels", "request.object.metadata.labels.none",
                "request.object.metadata.name | length(@)", "request.object.spec", *before])  # fmt: skip
        if rnd.random() < 0.4:
            said["default"] = rnd.choice(["d", "{{ request.object.metadata.name }}", ["d"], "", 0])
        out.append({"name": name, "variable": said})
        before.append(name)
    texts: list[Any] = [f"{{{{ {n}{tail} }}}}" for n in before for tail in ("", "", ".k", ".l[1]", " || 'none'")]
    return out, [*texts, *(f"t-{t}" for t in texts[:3])]


def exceptions(rnd: random.Random, i: int, kind: str) -> list[Obj]:
    """One or two PolicyExceptions for the made-up policy of that number."""
    out = []
    for n in range(rnd.choice((1, 1, 2))):
        about: Obj = {"kinds": rnd.choice(([kind], [kind], ["*"], ["Namespace", "ConfigMap"]))}
        if rnd.random() < 0.4:
            about["names"] = rnd.choice((["w*"], ["*-1", "*-2"], ["api"], ["team-?"]))
        if rnd.random() < 0.3:
            about["selector"] = {"matchLabels": {"app": rnd.choice(("web", "*", "?*"))}}
        if rnd.random() < 0.2:
            about["namespaces"] = [rnd.choice(("shop", "team-*"))]
        if rnd.random() < 0.15:
            about["operations"] = ["DELETE"]
        spec: Obj = {
            "match": {rnd.choice(("any", "all")): [{"resources": about}]},
            "exceptions": [{"policyName": f"made-up-{i}" if rnd.random() < 0.9 else "other",
                            "ruleNames": [rnd.choice((f"r{i}", f"r{i}", "r*", "*", "x"))]}],
        }  # fmt: skip
        if rnd.random() < 0.5:
            spec["conditions"] = {rnd.choice(("any", "all")): [
                {"key": rnd.choice(("{{ request.object.metadata.labels.app }}", "{{ request.object.metadata.name }}",
                                    "{{ request.object.metadata.labels.app || 'none' }}", "{{ request.operation }}",
                                    "{{ request.object.spec.replicas || `0` }}", "{{ gone }}")),
                 "operator": rnd.choice(("Equals", "NotEquals", "AnyIn", "AnyNotIn", "GreaterThan")),
                 "value": rnd.choice(("web", "w*", ["web", "api*"], 1, "CREATE"))} for _ in range(rnd.choice((1, 2)))
            ]}  # fmt: skip
        out.append({"apiVersion": rnd.choice(("kyverno.io/v2", "kyverno.io/v2beta1")), "kind": "PolicyException",
                    "metadata": {"name": f"e{n}", "namespace": "kyverno"}, "spec": spec})  # fmt: skip
    return out


def policy(rnd: random.Random, i: int, kind: str) -> Obj:
    match: Obj = {"resources": {"kinds": [kind]}}
    roll = rnd.random()
    if roll < 0.15:
        match["resources"]["names"] = [rnd.choice(["w*", "api", "?", "team-*"])]
    elif roll < 0.3:
        match["resources"]["selector"] = {"matchLabels": {"app": rnd.choice(["web", "api"])}}
    elif roll < 0.4 and kind != "Namespace":
        match["resources"]["namespaces"] = [rnd.choice(["shop", "team-*"])]
    rule: Obj = {"name": f"r{i}", "match": {"any": [match]}}
    if rnd.random() < 0.15:
        rule["exclude"] = {"any": [{"resources": {"names": [rnd.choice(["web", "x", "a*"])]}}]}
    if rnd.random() < 0.3:
        block = rnd.choice(["all", "any"])
        rule["preconditions"] = {block: [condition(rnd) for _ in range(rnd.randint(1, 2))]}
    named: list[str] = []
    more: list[Any] = []
    if rnd.random() < 0.35:
        rule["context"], more = entries(rnd, "v", "request.object.metadata.name", named)
        if "preconditions" in rule and rnd.random() < 0.4:
            asked = {"key": rnd.choice(more), "operator": rnd.choice(["Equals", "NotEquals", "AnyIn"]), "value": "web"}
            rule["preconditions"] = {"all": [asked]}
    if rnd.random() < 0.3:
        own: list[Obj] = []
        if rnd.random() < 0.35:
            own, more = entries(rnd, "w", rnd.choice(["element", "elementIndex", "element.nm"]), named)
        each = pattern(
            rnd, ELEMENT_VALUES + VALUES[:6] + more * 2,
            ["e-{{ elementIndex }}", "e-{{ element }}", "e-{{ element.nm }}"],
        )  # fmt: skip
        if own:
            each["context"] = own
        each["list"] = rnd.choice(LISTS)
        if rnd.random() < 0.2:
            word = rnd.choice(["Equals", "NotEquals"])
            each["preconditions"] = {"all": [{"key": "{{ elementIndex }}", "operator": word,
                                              "value": rnd.choice([0, "0", 1])}]}  # fmt: skip
        rule["generate"] = {"foreach": [each]}
    else:
        rule["generate"] = pattern(rnd, VALUES + more * 2, NAME_TEXTS)
    rule["generate"]["synchronize"] = rnd.random() < 0.5
    if rnd.random() < 0.3:
        rule["generate"]["generateExisting"] = True
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": f"made-up-{i}"},
            "spec": {"rules": [rule]}}  # fmt: skip


def clones(kyverno: str, tally: Tally) -> None:
    """A clone through `kyverno test`: kube-noob's file passes, and a changed one fails. Kyverno's command line
    does not carry out a cloneList (it creates a target without a kind or a name), so that one has no oracle."""
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a", "uid": "c-1"}}
    source = {"apiVersion": "v1", "kind": "ConfigMap",
              "metadata": {"name": "base", "namespace": "default", "uid": "u-9", "resourceVersion": "12",
                           "creationTimestamp": "2024-01-01T00:00:00Z", "labels": {"copy": "yes"},
                           "annotations": {"note": "kept"},
                           "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "o", "uid": "z"}]},
              "data": {"k": "v", "count": "5"}}  # fmt: skip
    match = {"any": [{"resources": {"kinds": ["Namespace"]}}]}
    cases = {
        "clone": {"apiVersion": "v1", "kind": "ConfigMap", "name": "base",
                  "namespace": "{{request.object.metadata.name}}", "synchronize": True,
                  "clone": {"namespace": "default", "name": "base"}},
    }  # fmt: skip
    for name, generate in cases.items():
        made_policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": f"p-{name}"},
                       "spec": {"rules": [{"name": "r", "match": match, "generate": generate}]}}  # fmt: skip
        report = kg.materialize([made_policy], kg.FileSource([space, source]), kg.Options(kyverno_labels=True))
        objects = [o for row in report["rows"] for o in row.objects]
        if len(objects) != 1:
            tally.counts[f"{name}: DIFFERENT"] += 1
            tally.different.append(
                f"{name}: kube-noob made {len(objects)} objects: {[r.reason for r in report['rows']]}"
            )
            continue
        changed = copy.deepcopy(objects[0])
        changed["data"]["k"] = "other"
        verdicts = []
        for expected in (objects[0], changed):
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "policy.yaml").write_text(yamlio.dump_yaml(made_policy), encoding="utf-8")
                (d / "resource.yaml").write_text(yamlio.dump_yaml(space), encoding="utf-8")
                (d / "source.yaml").write_text(yamlio.dump_yaml(source), encoding="utf-8")
                (d / "generated.yaml").write_text(yamlio.dump_yaml(expected), encoding="utf-8")
                test = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": {"name": "t"},
                        "policies": ["policy.yaml"], "resources": ["resource.yaml"],
                        "results": [{"policy": f"p-{name}", "rule": "r", "resources": ["team-a"], "kind": "Namespace",
                                     "result": "pass", "generatedResource": "generated.yaml",
                                     "cloneSourceResource": "source.yaml"}]}  # fmt: skip
                (d / "kyverno-test.yaml").write_text(yamlio.dump_yaml(test), encoding="utf-8")
                run = subprocess.run(
                    [kyverno, "test", str(d)], capture_output=True, text=True, timeout=120, check=False
                )
                verdicts.append(run.returncode == 0 and "1 tests passed and 0 tests failed" in run.stdout)
                said = run.stdout[-400:]
        if verdicts == [True, False]:
            tally.counts[f"{name}: the same object (kyverno test passes it, and fails one changed value)"] += 1
        else:
            tally.counts[f"{name}: DIFFERENT"] += 1
            tally.different.append(
                f"{name}: kyverno test said {verdicts} of kube-noob's file and a changed one: {said}"
            )


def cleanups(oracle: str, root: Path, tally: Tally, rnd: random.Random, rounds: int) -> None:
    """The conditions of the library's cleanup policies, on made-up objects, against Kyverno's own evaluator of
    conditions (the Go program of scripts/kyverno_vars_oracle.py). Kyverno has no command line for a cleanup run,
    so the walk around the conditions (kinds, match, exclude, `all` before `any`) is followed by reading only."""
    import datetime as dt

    from kube_noob import kyverno_cleanup as kcl

    now = dt.datetime.now(dt.UTC)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    policies = [p for path in sorted(root.rglob("*.yaml")) if not any(x.startswith(".") for x in path.parts)
                for p in load(path) if kcl.is_cleanup(p)]  # fmt: skip
    tally.counts["cleanup: policies of the library"] = len(policies)
    cases, wanted = [], []
    for policy in policies:
        kinds = [k for b in kcl._blocks(policy["spec"].get("match")) if isinstance(b, dict)
                 for k in (b.get("resources") or {}).get("kinds") or []]  # fmt: skip
        for i in range(rounds):
            # Made an hour ago or in an hour: far enough from now for the oracle's clock and this one to agree.
            made = now + dt.timedelta(hours=rnd.choice([-1, 1]) * rnd.randint(1, 500))
            o = trigger(rnd, kinds[0].rpartition("/")[2])
            o["metadata"]["name"] = f"c{i}"
            o["metadata"]["creationTimestamp"] = made.strftime("%Y-%m-%dT%H:%M:%SZ")
            o.setdefault("spec", {})["replicas"] = rnd.choice([0, 0, 1, 3])
            if rnd.random() < 0.5:
                o["metadata"]["ownerReferences"] = [{"kind": "ReplicaSet", "name": "x", "uid": "u"}]
            report = kcl.dry_run([policy], kg.FileSource([o]), stamp, ttl=False)
            if not report["rows"]:
                continue
            context = {"target": o, "request": {"namespace": o["metadata"].get("namespace", "")}}
            cases.append({"c": policy["spec"].get("conditions"), "d": context, "k": True})
            wanted.append((policy["metadata"]["name"], report["rows"][0]))
    text = "".join(json.dumps(c) + "\n" for c in cases)
    run = subprocess.run([oracle], input=text, capture_output=True, text=True, timeout=300, check=False)
    for (name, row), line in zip(wanted, run.stdout.splitlines(), strict=True):
        said = json.loads(line)
        theirs = ("delete" if said["v"] else "keep") if said.get("ok") else "error"
        if row.outcome == "refused":
            tally.counts["cleanup: not determined"] += 1
        elif row.outcome == theirs:
            tally.counts[f"cleanup: the same, {theirs}"] += 1
        else:
            tally.counts["cleanup: DIFFERENT"] += 1
            tally.different.append(f"cleanup {name}: here {row.outcome} ({row.reason}), Kyverno's conditions {theirs}")


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--kyverno", required=True, help="the kyverno command line, version 1.19")
    ap.add_argument("--library", type=Path, help="a clone of kyverno/policies, branch release-1.19")
    ap.add_argument("--fuzz", type=int, default=0, help="made-up rules, each on 6 made-up triggers")
    ap.add_argument("--oracle", help="the Go program of scripts/kyverno_vars_oracle.py, for the cleanup conditions")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--per-rule", type=int, default=6, help="made-up triggers for each kind a library rule matches")
    ap.add_argument("--min-decided", type=float, default=0.5, help="the least share of pairs that must be decided")
    ap.add_argument("--min-generated", type=int, default=1, help="the least pairs in which objects were compared")
    ap.add_argument("--record", type=Path, help="write rules, triggers and Kyverno's objects, for the tests")
    ap.add_argument("--show", type=int, default=10)
    args = ap.parse_args()
    rnd = random.Random(args.seed)  # noqa: S311
    tally = Tally()
    refused: Counter[str] = Counter()
    if args.library:
        refused = library(args.kyverno, args.library, tally, rnd, args.per_rule)
        clones(args.kyverno, tally)
        if args.oracle:
            cleanups(args.oracle, args.library, tally, rnd, 200)
    kinds = ["Deployment", "Namespace", "ConfigMap"]
    for i in range(args.fuzz):
        kind = rnd.choice(kinds)
        made = policy(rnd, i, kind)
        triggers = with_uids(
            [trigger(rnd, rnd.choice([kind, kind, kind, rnd.choice(kinds)])) for _ in range(6)], f"f{i}"
        )
        tally.compare(args.kyverno, made, triggers, "made-up")
        if rnd.random() < 0.4:
            tally.compare(args.kyverno, made, triggers, "excepted", exceptions=exceptions(rnd, i, kind))
    for k, n in sorted(tally.counts.items()):
        print(f"{n:7d}  {k}")
    if args.library:
        for name, n in sorted(tally.by_rule.items()):
            if not name.startswith("made-up-"):
                print(f"         library rule {name}: the same objects as Kyverno on {n} triggers")
    for reason, n in refused.most_common():
        print(f"         library rule not followed ({n}): {reason}")
    for reason, n in tally.reasons.most_common(14):
        print(f"         not determined {n:5d}: {reason}")
    for d in tally.different[: args.show]:
        print("DIFFERENT:", d)
    ours = {k: n for k, n in tally.counts.items() if not k.startswith("cleanup")}
    pairs = sum(n for k, n in ours.items() if ": the same" in k or ": nothing, both" in k or "DIFFERENT" in k
                or ": not determined" in k)  # fmt: skip
    decided = sum(n for k, n in ours.items() if ": the same" in k or ": nothing, both" in k)
    generated = sum(n for k, n in ours.items() if ": the same" in k)
    different = sum(n for k, n in tally.counts.items() if "DIFFERENT" in k)
    print(f"{pairs:7d}  pairs of rule and trigger, {decided} decided the same, {generated} of them with objects")
    if args.record and not different:
        kept = {"source": "kyverno apply -o of Kyverno 1.19.2", "cases": tally.record}
        args.record.write_text(json.dumps(kept, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"recorded {len(tally.record)} cases in {args.record}")
    if different:
        print(f"FAILED: {different} pairs differ from Kyverno")
        return 1
    if decided == 0 or generated < args.min_generated:
        print(f"FAILED: too little was compared ({decided} decided, {generated} with objects)")
        return 1
    if decided / max(1, pairs) < args.min_decided:
        print(f"FAILED: only {decided / pairs:.1%} of the pairs were decided, below {args.min_decided:.0%}")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
