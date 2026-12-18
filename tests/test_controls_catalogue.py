"""The controls catalogue is read from the code, so the website, the docs and a video cannot advertise a control the
code does not run, or miss one it does (G510)."""

from __future__ import annotations

import ast
import collections
import importlib.util
import json
import shlex
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import __version__, controls
from kube_noob.cli import build_parser, main

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import controls_doc  # noqa: E402

#: One workload per assumption an edge can rest on that the examples below do not already reach: a Secret volume, a
#: device, `get` on pods/exec alone, an egress rule to pods anywhere, and a mutating webhook.
BUNDLE = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: g510}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      serviceAccountName: web
      volumes: [{name: creds, secret: {secretName: db-creds}}]
      containers:
      - name: web
        image: registry.example/web@sha256:0000000000000000000000000000000000000000000000000000000000000000
        resources: {limits: {nvidia.com/gpu: 1}}
        volumeMounts: [{name: creds, mountPath: /etc/creds}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: web, namespace: g510}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: exec-get, namespace: g510}
rules: [{apiGroups: [""], resources: [pods/exec], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: web-exec, namespace: g510}
subjects: [{kind: ServiceAccount, name: web, namespace: g510}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: exec-get}
---
apiVersion: v1
kind: Secret
metadata: {name: db-creds, namespace: g510}
type: Opaque
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: egress, namespace: g510}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress: [{to: [{namespaceSelector: {}, podSelector: {matchLabels: {app: api}}}]}]
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata: {name: inject}
webhooks: []
"""


@pytest.fixture(scope="module")
def cat() -> dict[str, Any]:
    return controls.catalogue()


def _rc(cat: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in cat["controls"] if c["family"] == "containment"]


def test_the_containment_entries_are_the_objectives_the_model_accepts(cat: dict[str, Any]) -> None:
    from kube_noob.containment.html import OBJECTIVES
    from kube_noob.containment.model import EVIDENCE_ONLY, KNOWN_OBJECTIVES, REQUIRED_OBJECTIVES

    rc = _rc(cat)
    assert [c["id"] for c in rc] == list(KNOWN_OBJECTIVES)
    assert [(c["id"], c["question"]) for c in rc] == list(OBJECTIVES)
    assert [c["id"] for c in rc if c["required"]] == list(REQUIRED_OBJECTIVES)
    assert [c["id"] for c in rc if not c["decides"]] == sorted(EVIDENCE_ONLY)


def test_every_assumption_an_objective_closes_under_is_one_a_profile_can_accept(cat: dict[str, Any]) -> None:
    from kube_noob.containment.profile import KNOWN_ASSUMPTIONS

    named = [a for c in _rc(cat) for a in c["closesUnder"]]
    assert named and set(named) <= set(KNOWN_ASSUMPTIONS)
    # ... and every one a profile can accept closes something: an assumption nothing rests on would be a dead entry.
    assert set(named) == set(KNOWN_ASSUMPTIONS)
    assert [a["id"] for a in cat["assumptions"]] == list(KNOWN_ASSUMPTIONS)
    assert [a["claims"] for a in cat["assumptions"]] == list(KNOWN_ASSUMPTIONS.values())


def test_an_objective_closes_under_exactly_the_assumptions_its_edges_rest_on() -> None:
    """The one table here the code does not hold: checked against the edges the readers write, both ways."""
    from kube_noob.containment import assess, profile
    from kube_noob.containment.peers import BOUNDARY

    files = ("examples/insecure-deployment.yaml", "examples/netpol-shop.yaml", "tests/fixtures/posture/seeded.yaml")
    text = "\n---\n".join([BUNDLE, *((ROOT / f).read_text(encoding="utf-8") for f in files)])
    report = assess.assess_text(text, profile.Profile(), keep_edges=True)
    seen: dict[str, set[str]] = collections.defaultdict(set)
    for w in report["workloads"]:
        for edge in w["edges"]:
            seen[edge["objective"]].update(a for a in edge["assumptions"] if not a.startswith(BOUNDARY))
    declared = {oid: set(names) for oid, names in controls.closes_under().items() if names}
    assert {oid: names for oid, names in seen.items() if names} == declared


def test_every_command_the_catalogue_prints_parses_with_the_real_parser(cat: dict[str, Any]) -> None:
    parser = build_parser()
    commands = [c["command"] for c in cat["controls"]] + [x for s in cat["surfaces"] for x in s["commands"]]
    assert len(commands) >= len(cat["controls"])
    for command in commands:
        words = shlex.split(command)
        assert words[0] == "kube-noob", command
        try:
            parser.parse_args(words[1:])
        except SystemExit as exc:  # argparse's way of refusing
            pytest.fail(f"{command!r} does not parse (exit {exc.code})")


def _contain_flags() -> dict[str, str]:
    """`posture contain`'s options -> their help, from the parser the CLI runs (it lived in controls.py, which the
    Claude plugin now ships without the CLI, G538)."""
    import argparse

    def sub(parser: argparse.ArgumentParser, name: str) -> argparse.ArgumentParser:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction) and name in action.choices:
                return action.choices[name]  # type: ignore[no-any-return]
        raise KeyError(name)

    contain = sub(sub(build_parser(), "posture"), "contain")
    return {opt: str(a.help or "") for a in contain._actions for opt in a.option_strings}


def test_every_evidence_flag_is_an_option_of_posture_contain(cat: dict[str, Any]) -> None:
    from kube_noob.containment.evidence import KINDS

    options = _contain_flags()
    named = {f for c in cat["controls"] for f in c["evidence"]} | {e["flag"] for e in cat["evidence"]}
    assert named and named <= set(options), sorted(named - set(options))
    assert {e["kind"] for e in cat["evidence"]} - {"directory"} == set(KINDS)
    for e in cat["evidence"]:
        assert e["reads"] == options[e["flag"]] and e["reads"]
        assert importlib.util.find_spec(e["reader"]) is not None, e["reader"]
        assert e["controls"] == [c["id"] for c in cat["controls"] if e["flag"] in c["evidence"]]


def test_every_audit_rule_and_image_check_is_in_exactly_one_control(cat: dict[str, Any]) -> None:
    from kube_noob.audit.engine import list_rules
    from kube_noob.build.containerfile import CHECKS

    def held(family: str) -> list[str]:
        return [r for c in cat["controls"] if c["family"] == family for r in c.get("rules", [])]

    rules = list_rules()
    assert sorted(held("spec")) == sorted(str(r["ruleId"]) for r in rules)
    assert len(set(held("spec"))) == len(held("spec"))
    assert {str(r["category"]) for r in rules} == set(controls.spec_categories())
    assert sorted(held("image")) == sorted(CHECKS)
    assert len(set(held("image"))) == len(held("image"))
    for c in cat["controls"]:
        if "rules" in c:
            assert len(c["checks"]) == len(c["rules"]) and all(
                line.startswith(rid + " ") for line, rid in zip(c["checks"], c["rules"], strict=True)
            )


def test_every_attack_class_surface_and_technique_is_from_its_vocabulary(cat: dict[str, Any]) -> None:
    attacks = {a["id"] for a in cat["attacks"]}
    surfaces = {s["id"] for s in cat["surfaces"]}
    assert attacks == set(controls.ATTACKS)
    assert surfaces == {"image", "spec", "cluster-export", "runtime-evidence"}
    cited = set()
    for c in cat["controls"]:
        assert c["checks"] and c["command"] and c["question"]
        assert set(c["attacks"]) <= attacks and set(c["assesses"]) <= surfaces
        for t in c["attack"]:
            assert t["name"] == controls.TECHNIQUES[t["id"]][0]
            assert t["url"] == "https://attack.mitre.org/techniques/" + t["id"].replace(".", "/") + "/"
            cited.add(t["id"])
    # Each technique in the table names the page it was checked on, and none is kept that no control cites.
    source = (ROOT / "src" / "kube_noob" / "controls.py").read_text(encoding="utf-8")
    for tid in controls.TECHNIQUES:
        assert f"# https://attack.mitre.org/techniques/{tid.replace('.', '/')}/" in source, tid
    assert cited == set(controls.TECHNIQUES)
    ids = [c["id"] for c in cat["controls"]]
    assert len(ids) == len(set(ids))
    assert [f["id"] for f in cat["families"]] == list(dict.fromkeys(c["family"] for c in cat["controls"]))


def test_no_reader_writes_the_evidence_only_objective(cat: dict[str, Any]) -> None:
    """RC-6's entry says no reader in this release writes it; that stays true or the entry changes."""
    rc6 = next(c for c in cat["controls"] if c["id"] == "RC-6")
    assert rc6["assesses"] == [] and any("no reader" in line for line in rc6["checks"])
    for path in sorted((ROOT / "src" / "kube_noob" / "containment").glob("*.py")):
        if path.name in {"model.py", "html.py"}:
            continue
        literals = {
            n.value
            for n in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        }
        assert "RC-6" not in literals, path.name


def test_the_json_and_yaml_output_is_the_catalogue(capsys: pytest.CaptureFixture[str], cat: dict[str, Any]) -> None:
    assert main(["posture", "controls", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out) == cat
    assert main(["posture", "controls", "--format", "yaml"]) == 0
    assert yaml.safe_load(capsys.readouterr().out) == cat
    assert cat["schema"] == "kube-noob/controls v1" and cat["release"] == __version__


def test_the_text_output_lists_every_control_by_family(capsys: pytest.CaptureFixture[str], cat: dict[str, Any]) -> None:
    assert main(["posture", "controls"]) == 0
    out = capsys.readouterr().out
    for fam in cat["families"]:
        assert fam["title"] in out
    for c in cat["controls"]:
        assert f"  {c['id']} " in out and c["command"] in out


def test_the_mcp_tool_returns_the_same_catalogue(cat: dict[str, Any]) -> None:
    from kube_noob import toolkit as tk
    from kube_noob.config import load_settings

    kit = tk.Toolkit(load_settings())
    spec = next(s for s in kit.specs() if s.name == "list_controls")
    assert spec.fn(tk.EmptyIn()) == cat


def test_the_runtime_security_guide_is_generated_from_the_catalogue() -> None:
    assert controls_doc.main(["--check"]) == 0
    doc = (ROOT / "docs" / "runtime-security.md").read_text(encoding="utf-8")
    for c in controls.controls():
        assert f"| {c.id} |" in doc


def test_a_stale_guide_is_refused(tmp_path: Path) -> None:
    gen = controls_doc
    doc = tmp_path / "runtime-security.md"
    doc.write_text((ROOT / "docs" / "runtime-security.md").read_text(encoding="utf-8").replace("| RC-8 |", "| RC-9 |"))
    assert gen.main(["--check", "--doc", str(doc)]) == 1
    assert gen.main(["--doc", str(doc)]) == 0 and gen.main(["--check", "--doc", str(doc)]) == 0
    doc.write_text("no markers here\n")
    assert gen.main(["--doc", str(doc)]) == 1 and doc.read_text() == "no markers here\n"
