"""Whether a file is a policy or an exception at all, by the schema of Kyverno's CustomResourceDefinitions (G660).

Each answer here is one Kyverno 1.19.2's command line gave; `scripts/kyverno_shapes.py --kyverno` asks it about as many
made-up ones as one likes."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from kube_noob import kyverno_shape as shape

Obj = dict[str, Any]
RESOURCES: Obj = {"kinds": ["Pod"], "names": ["a*"], "selector": {"matchLabels": {"a": "b"}}}
EXCEPTION: Obj = {
    "apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "e", "namespace": "n"},
    "spec": {"match": {"any": [{"resources": RESOURCES}]}, "exceptions": [{"policyName": "p", "ruleNames": ["r"]}],
             "conditions": {"all": [{"key": "a", "operator": "Equals", "value": {"any": ["thing"]}}]}},
}  # fmt: skip
POLICY: Obj = {
    "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
    "spec": {"rules": [{"name": "r", "match": {"any": [{"resources": RESOURCES}]},
                        "context": [{"name": "v", "variable": {"value": {"x": [1, "a"]}}}],
                        "validate": {"message": "no", "pattern": {"anything": [{"at": "all"}, 3]}}}]},
}  # fmt: skip


def _with(o: Obj, at: str, value: Any) -> Obj:
    made: Any = copy.deepcopy(o)
    cur = made
    *way, last = [int(k) if k.isdigit() else k for k in at.split(".")]
    for key in way:
        cur = cur[key]
    cur[last] = value
    return dict(made)


def test_what_kyverno_takes_is_taken() -> None:
    for o in (EXCEPTION, POLICY, _with(EXCEPTION, "spec.conditions", None), _with(POLICY, "spec.background", False)):
        assert shape.wrong(o, strict=True) == ""
    assert shape.wrong({"apiVersion": "v1", "kind": "Pod", "spec": 3}) == ""  # no kind of Kyverno's


@pytest.mark.parametrize(
    ("at", "value", "why"),
    [
        ("spec.match.any.0.resources.names", "a*", "is a text, where a list is wanted"),
        ("spec.match.any.0.resources.kinds.0", True, "is true or false, where a text is wanted"),
        ("spec.match.any.0.resources.name", "a", "has both name and names"),
        ("spec.match.any.0.resources.selector.matchLabels.a", 3, "is a whole number, where a text is wanted"),
        ("spec.match.any", {"a": "b"}, "is a map, where a list is wanted"),
        ("spec.match", None, "spec has no match"),
        ("spec.exceptions.0.ruleNames", "r", "is a text, where a list is wanted"),
        ("spec.exceptions.0.policyName", None, "has no policyName"),
        ("spec.conditions.all.0.operator", "In", "is 'In', which is none of Equals"),
        ("spec.background", "false", "is a text, where true or false is wanted"),
        ("spec.odd", 1, "spec.odd is a field Kyverno does not know"),
        ("metadata.name", 3, "it has no name"),
        ("metadata.labels", {"a": 1}, "metadata.labels is no map of texts"),
    ],
)
def test_what_kyverno_refuses_of_an_exception_is_named(at: str, value: Any, why: str) -> None:
    assert why in shape.wrong(_with(EXCEPTION, at, value), strict=True)


@pytest.mark.parametrize(
    ("at", "value", "why"),
    [
        ("spec.rules", 3, "spec.rules is a whole number, where a list is wanted"),
        ("spec.rules.0", "r", "spec.rules[0] is a text, where a map is wanted"),
        ("spec.rules.0.match.any.0", ["a"], "spec.rules[0].match.any[0] is a list, where a map is wanted"),
        ("spec.rules.0.validate.message", False, "is true or false, where a text is wanted"),
        ("spec.rules.0.context.0", {"name": "v"}, "is not one of"),
    ],
)
def test_what_kyverno_refuses_of_a_policy_is_named(at: str, value: Any, why: str) -> None:
    assert why in shape.wrong(_with(POLICY, at, value))
    assert shape.wrong(_with(POLICY, "spec.rules.0.odd", 1)) == ""  # an API server leaves such a field out
