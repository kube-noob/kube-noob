"""The comparison with Kyverno has to fail when the compiler is wrong, and when it has compared too little (G655).

A review found that the first version ended well with every pair "cannot say", and with a compiler whose rules denied
everything. Here the recorded answers of Kyverno's command line are held to compilers that are broken on purpose.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from kube_noob import kyverno_compile as kc
from kube_noob import vap

ROOT = Path(__file__).parent.parent
RECORD = json.loads((ROOT / "tests" / "data" / "kyverno_cli_conditions.json").read_text(encoding="utf-8"))
WHAT = "made-up condition"


def _script() -> Any:
    spec = importlib.util.spec_from_file_location("kyverno_parity", ROOT / "scripts" / "kyverno_parity.py")
    assert spec is not None and spec.loader is not None
    made = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(made)
    return made


parity = _script()
Says = Callable[[str, str], tuple[str, str]]


def _totals(broken: Says, compiled: float = 1.0) -> Counter[str]:
    """What the script would have counted over two recorded rounds, had the compiler answered as ``broken`` does."""
    t: Counter[str] = Counter()
    for round_ in RECORD["rounds"][:2]:
        for i, made in enumerate(round_["rules"]):
            t[f"{WHAT} rules"] += 1
            if i >= compiled * len(round_["rules"]):
                continue
            rule = {"name": "r", "match": {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]},
                    **{k: made[k] for k in ("context", "preconditions", "validate") if k in made}}  # fmt: skip
            policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
                      "spec": {"validationFailureAction": "Enforce", "background": False, "rules": [rule]}}  # fmt: skip
            c = kc.compile_policy(policy, cli=True)[0]
            if not c.objects:
                continue
            t[f"{WHAT} rules compiled"] += 1
            for fields, theirs in zip(round_["objects"], made["kyverno"], strict=True):
                about = {"name": "o", "namespace": "default", **fields.get("metadata", {})}
                o = {"apiVersion": "kn.test/v1", "kind": "Probe", **fields, "metadata": about}
                kind = parity.judge(theirs, *broken(*kc.status(c, vap.Request(o))))
                t[f"{WHAT} pairs compared"] += 1
                t[f"{WHAT} pairs where Kyverno said {theirs}"] += 1
                t[f"{WHAT} pairs: {kind}"] += 1
    return t


def test_the_compiler_as_it_is_passes() -> None:
    assert parity.shown_too_little(_totals(lambda word, why: (word, why)), WHAT) == []


@pytest.mark.parametrize(
    ("name", "broken"),
    [
        ("answers nothing", lambda word, why: ("undetermined", "")),
        ("denies everything", lambda word, why: ("fail", "no")),
        ("denies everything and says it cannot tell", lambda word, why: ("fail", "cannot tell")),
        ("admits everything", lambda word, why: ("pass", "")),
        ("takes an error for a skip", lambda word, why: ("skip" if word == "error" else word, why)),
        ("takes a skip for a failure", lambda word, why: ("fail" if word == "skip" else word, "")),
    ],
)
def test_a_broken_compiler_does_not(name: str, broken: Says) -> None:
    assert parity.shown_too_little(_totals(broken), WHAT), name


def test_a_run_that_compiled_little_or_compared_nothing_does_not() -> None:
    said = parity.shown_too_little(_totals(lambda word, why: (word, why), compiled=0.3), WHAT)
    assert any("rules compiled" in line for line in said)
    assert parity.shown_too_little(Counter(), WHAT)


def test_every_kind_of_round_a_script_can_be_asked_for_is_run() -> None:
    """A merge once left the podSecurity rounds out of the script and their option in: nothing was compared, and only
    the count of what was shown said so."""
    for path in sorted((ROOT / "scripts").glob("kyverno_*parity.py")):
        text = path.read_text(encoding="utf-8")
        made = {n.name for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)}
        asked = {m.replace("-", "_") for m in re.findall(r'add_argument\(\s*"--([a-z-]+)"', text)}
        assert not {a for a in asked if not re.search(rf"\b(?:args|a)\.{a}\b", text)}, path.name
        assert not {n for n in made if n != "main" and len(re.findall(rf"\b{n}\b", text)) < 2}, path.name


@pytest.mark.parametrize(
    ("theirs", "mine", "why", "kind"),
    [("fail", "fail", "", "same"), ("fail", "pass", "", "LET THROUGH"), ("error", "skip", "", "LET THROUGH"),
     ("error", "not matched", "", "LET THROUGH"), ("pass", "fail", "kube-noob cannot tell how", "refused more"),
     ("pass", "fail", "no", "other"), ("fail", "undetermined", "", "cannot say"), ("skip", "pass", "", "other")],
)  # fmt: skip
def test_each_pair_is_named_for_what_it_is(theirs: str, mine: str, why: str, kind: str) -> None:
    assert parity.judge(theirs, mine, why) == kind
