"""Kyverno's preconditions and deny conditions, compiled (G655).

The record in ``tests/data/kyverno_cli_conditions.json`` is what Kyverno 1.19.2's own command line said of made-up
rules on made-up objects; ``scripts/kyverno_parity.py --conditions`` writes it and CI asks Kyverno again.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_conditions as cond
from kube_noob import kyverno_jmespath as kj

Obj = dict[str, Any]
RECORD = json.loads((Path(__file__).parent / "data" / "kyverno_cli_conditions.json").read_text(encoding="utf-8"))
PROBE = {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]}


def _policy(rule: Obj, action: str = "Enforce", **spec: Any) -> Obj:
    return {
        "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
        "spec": {"validationFailureAction": action, "background": False, "rules": [rule], **spec},
    }  # fmt: skip


def _rule(deny: Any = None, pre: Any = None, pattern: Any = None, **more: Any) -> Obj:
    rule: Obj = {"name": "r", "match": PROBE, "validate": {"message": "no"}, **more}
    if pattern is not None:
        rule["validate"]["pattern"] = pattern
    else:
        rule["validate"]["deny"] = {} if deny is None else {"conditions": deny}
    if pre is not None:
        rule["preconditions"] = pre
    return rule


def _probe(**fields: Any) -> Obj:
    return {"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": {"name": "o", "namespace": "default"}, **fields}


def _says(rule: Obj, *, cli: bool = True, operation: str = "CREATE", old: Obj | None = None, **fields: Any) -> str:
    c = kc.compile_policy(_policy(rule), cli=cli)[0]
    assert c.objects, c.refused
    target = None if operation == "DELETE" else _probe(**fields)
    gone = _probe(**fields) if operation == "DELETE" else old
    return kc.status(c, vap.Request(target, old=gone, operation=operation))[0]


def _one(key: Any, operator: str, value: Any) -> Obj:
    return {"all": [{"key": key, "operator": operator, "value": value}]}


# -- held to Kyverno's own command line --------------------------------------------------------------------------------


def test_the_record_is_of_kyverno_1_19_and_has_all_four_answers() -> None:
    assert RECORD["kyverno"].startswith("1.19.")
    words = {w for r in RECORD["rounds"] for rule in r["rules"] for w in rule["kyverno"]}
    assert words == {"pass", "fail", "skip", "error"}
    assert sum(len(r["rules"]) * len(r["objects"]) for r in RECORD["rounds"]) > 8000


def test_what_kyverno_fails_or_ends_in_an_error_is_never_let_through() -> None:
    same = refused_more = compiled = 0
    for round_ in RECORD["rounds"]:
        for made in round_["rules"]:
            rule = {"name": "r", "match": PROBE, **{k: made[k] for k in ("preconditions", "validate") if k in made}}
            c = kc.compile_policy(_policy(rule), cli=True)[0]
            if not c.objects:
                continue
            compiled += 1
            for fields, theirs in zip(round_["objects"], made["kyverno"], strict=True):
                mine, why = kc.status(c, vap.Request(_probe(**fields)))
                if mine == theirs:
                    same += 1
                    continue
                # The compiled rule refuses where it cannot tell how Kyverno reads a value, and says so.
                assert mine in {"fail", "error"} and "cannot tell" in why, (made, fields, theirs, mine, why)
                refused_more += 1
    # 180 at the time of the record: numbers Kyverno reads one way as a key and another as a value, and texts
    # with the words it reads its own errors by.
    assert compiled > 150 and same > 9500 and refused_more < 220, (compiled, same, refused_more)


# -- variables ---------------------------------------------------------------------------------------------------------


def test_a_field_that_is_not_there_is_an_error_of_the_rule_and_a_default_takes_its_place() -> None:
    bare = _rule(_one("{{ request.object.a.b }}", "Equals", "x"))
    assert _says(bare, a={"b": "x"}) == "fail"
    assert _says(bare, a={"b": "y"}) == "pass"
    assert _says(bare, a={}) == "error"  # Kyverno: "failed to resolve request.object.a.b"
    assert _says(bare) == "error"
    assert _says(bare, a="text") == "pass"  # a field of what is no map is null, and null equals nothing
    kept = _rule(_one("{{ request.object.a.b || 'x' }}", "Equals", "x"))
    assert _says(kept) == "fail" and _says(kept, a={"b": ""}) == "fail" and _says(kept, a={"b": "y"}) == "pass"


def test_an_error_refuses_unless_the_policy_says_ignore() -> None:
    rule = _rule(_one("{{ request.object.a }}", "Equals", "x"))
    refusing = kc.compile_policy(_policy(rule))[0]
    ignoring = kc.compile_policy(_policy(rule, failurePolicy="Ignore"))[0]
    assert vap.decide(refusing.objects[0], refusing.objects[1:2], vap.Request(_probe())).outcome == "denied"
    assert vap.decide(ignoring.objects[0], ignoring.objects[1:2], vap.Request(_probe())).outcome == "allowed"
    # Under Audit a failure is reported and an error still refuses: a second policy, bound to deny.
    audit = kc.compile_policy(_policy(rule, action="Audit"))[0]
    assert [o["metadata"]["name"] for o in audit.objects] == ["p.r", "p.r", "p.r.on-error", "p.r.on-error"]
    assert audit.objects[1]["spec"]["validationActions"] == ["Audit"]
    assert audit.objects[3]["spec"]["validationActions"] == ["Deny"]


def test_projections_filters_and_pipes_read_as_kyvernos_jmespath_reads_them() -> None:
    world, obj = kj.World(), {"a": [{"n": "x", "v": 1}, {"n": "y"}, "text", {"n": None}], "m": {"k": [1, [2, 3]]}}
    asked = {
        "request.object.a[].n": ["x", "y"],
        "request.object.a[*].v": [1],
        "request.object.a[?n=='y']": [{"n": "y"}],
        "request.object.a[?v > `0`].n | [0]": "x",
        "request.object.m.k[]": [1, 2, 3],
        "request.object.a[-1]": {"n": None},
        "request.object.a[9]": None,
        "request.object.[m, nope]": [{"k": [1, [2, 3]]}, None],
        "!(request.object.nope)": True,
        "request.object.nope || request.object.m.k[0]": 1,
        "request.object.a[0].n == 'x' && request.object.m": {"k": [1, [2, 3]]},
    }
    for text, wanted in asked.items():
        val = kj.write(text, world, kc._Names())
        got = cel.evaluate(val.cel, {"object": obj, "oldObject": None, "request": {"operation": "CREATE"}})
        assert (got[0] if val.miss else got) == wanted, text
    for text in ("request.object.nope", "request.object.m.nope.deeper"):
        val = kj.write(text, world, kc._Names())
        assert val.miss and cel.evaluate(val.cel, {"object": obj, "oldObject": None, "request": {}}) == [], text


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("images.containers", "images"),
        ("request.userInfo.username", "request.userInfo"),
        ("sum(request.object.a)", "the function sum"),
        ("length(request.object.a, request.object.b)", "length with 2 arguments"),
        ("request.object.a.keys(@)[0]", "order is left to chance"),
        ("request.object.a.*", "values of a map"),
        ("request.object.a[0:2]", "a slice"),
        ("request", "request as a value"),
    ],
)
def test_what_is_not_written_says_so(text: str, why: str) -> None:
    with pytest.raises(kj.Unwritten, match=why):
        kj.write(text, kj.World(), kc._Names())


def test_the_parser_binds_as_the_library_kyverno_pins() -> None:
    assert kj.parse("a.b || c").kind == "or"
    assert kj.parse("a | b || c").kind == "pipe"
    assert kj.parse("a[].b").kind == "projection"
    assert kj.parse("!a == b").kind == "compare"  # `!` binds tighter than `==`
    assert kj.parse("!a.b").kind == "sub"  # ...and tighter than a dot: this is (!a).b, which is null
    assert kj.parse("a.keys(@)").children[1].kind == "function"
    assert kj.parse("'it\\'s'").value == "it's" and kj.parse("'a\\nb'").value == "a\\nb"
    for wrong in ("a.", "a[", "`not json`", "a ? b", "'open", "a..b"):
        with pytest.raises(kj.JmesSyntaxError):
            kj.parse(wrong)


# -- operators ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "operator", "value", "field", "wanted"),
    [
        ("{{ request.object.a }}", "Equals", "ng*", "nginx", "fail"),  # the value is a pattern for the key
        ("{{ request.object.a }}", "Equals", "1Gi", "1024Mi", "fail"),  # two quantities
        ("{{ request.object.a }}", "Equals", "1*", "1", "pass"),  # a key that is a quantity equals no text that is none
        ("{{ request.object.a }}", "Equals", "60m", "1h", "fail"),  # two durations
        ("{{ request.object.a }}", "Equals", 1, "1.0", "pass"),  # a text is read as a number only for a number key
        ("{{ request.object.a }}", "Equals", "1.0", 1, "fail"),
        ("{{ request.object.a }}", "NotEquals", "x", None, "pass"),  # a key that is null is not unequal to anything
        ("{{ request.object.a }}", "NotEquals", "x", True, "fail"),
        ("{{ request.object.a }}", "AnyIn", ["x", "y*"], "yes", "fail"),
        ("{{ request.object.a }}", "AnyIn", ["x", "y"], ["z", "y"], "fail"),
        ("{{ request.object.a }}", "AnyNotIn", ["x", "y"], ["x", "y"], "pass"),
        ("{{ request.object.a }}", "AnyNotIn", ["x", "y"], ["x", "z"], "fail"),
        ("{{ request.object.a }}", "AnyIn", "1-5", 3, "fail"),  # a range
        ("{{ request.object.a }}", "AnyIn", '["x","y"]', "y", "fail"),  # a text that is JSON is read as a list
        ("{{ request.object.a }}", "AnyIn", {"k": "v"}, "v", "pass"),
        ("{{ request.object.a }}", "AnyNotIn", {"k": "v"}, "v", "pass"),  # a map is of no use to either
    ],
)
def test_an_operator_compares_by_what_it_is_given(key: Any, operator: str, value: Any, field: Any, wanted: str) -> None:
    assert _says(_rule(_one(key, operator, value)), a=field) == wanted


def test_a_key_that_would_itself_be_a_pattern_is_refused_and_said_so() -> None:
    """``AnyIn`` matches both ways: a key of ``*`` matches every allowed value, which lets a label of ``*`` past an
    allow-list in Kyverno. CEL cannot run a pattern it is handed, so the request is refused."""
    c = kc.compile_policy(_policy(_rule(_one("{{ request.object.a }}", "AnyNotIn", ["x", "y"]))), cli=True)[0]
    word, why = kc.status(c, vap.Request(_probe(a="*")))
    assert word == "fail" and "cannot tell" in why


def test_any_stops_at_the_first_that_holds_and_all_is_still_asked() -> None:
    missing = {"key": "{{ request.object.nope }}", "operator": "Equals", "value": "x"}
    holds = {"key": "{{ request.object.a }}", "operator": "Equals", "value": "x"}
    assert _says(_rule({"any": [holds, missing]}), a="x") == "fail"  # the second is never asked
    assert _says(_rule({"any": [missing, holds]}), a="x") == "error"
    assert _says(_rule({"any": [holds], "all": [missing]}), a="y") == "error"  # `any` did not hold, and `all` is asked
    assert _says(_rule({"any": []}), a="x") == "pass"  # an `any` with nothing in it holds for nothing
    assert _says(_rule(None)) == "fail"  # a deny without conditions denies


def test_preconditions_decide_whether_the_rule_looks() -> None:
    creating = _one("{{ request.operation || 'BACKGROUND' }}", "Equals", "CREATE")
    rule = _rule(pattern={"a": "x"}, pre=creating)
    assert _says(rule, a="y") == "fail" and _says(rule, a="x") == "pass"
    assert _says(rule, a="y", operation="UPDATE") == "skip"
    unresolved = _rule(pattern={"a": "x"}, pre=_one("{{ request.object.b }}", "Equals", "1"))
    assert _says(unresolved, a="x") == "error"


def test_a_delete_reads_the_old_object_and_a_pattern_is_not_held_to_it() -> None:
    deny = _rule(_one("{{ request.object.a }}", "Equals", "x"))
    assert _says(deny, cli=False, operation="DELETE", a="x") == "fail"
    assert _says(deny, cli=False, operation="DELETE", a="y") == "pass"
    held = _rule(pattern={"a": "x"}, pre=_one("{{ request.object.b }}", "Equals", "1"))
    assert _says(held, cli=False, operation="DELETE", a="y", b="1") == "pass"
    assert _says(held, cli=False, operation="DELETE", a="y") == "error"  # its preconditions are still read


def test_an_update_of_an_object_that_already_failed_is_let_through_only_where_that_can_be_told() -> None:
    rule = _rule(_one("{{ request.object.a }}", "Equals", "x"))
    assert _says(rule, cli=False, operation="UPDATE", old=_probe(a="x"), a="x") == "skip"
    assert _says(rule, cli=False, operation="UPDATE", old=_probe(a="y"), a="x") == "fail"
    # A rule that reads the old object: what Kyverno finds there on its second reading is not followed.
    changed = _rule(_one("{{ request.object.a }}", "NotEquals", "{{ request.oldObject.a }}"))
    c = kc.compile_policy(_policy(changed))[0]
    assert any("request.oldObject" in note for note in c.notes)
    assert _says(changed, cli=False, operation="UPDATE", old=_probe(a="y"), a="x") == "fail"
    assert _says(changed, cli=False, operation="UPDATE", old=_probe(a="x"), a="x") == "pass"


def test_what_kyvernos_own_check_of_a_policy_refuses_is_not_compiled() -> None:
    for conditions, why in [
        (_one("{{ 'a' }}", "Equals", "a"), "does not take"),
        ({"all": [{"key": "{{ request.object.a }}", "operator": "Equals"}]}, "without a key, an operator or a value"),
        (_one("{{ request.object.a }}", "Sounds", "a"), "the operator Sounds"),
        (_one("{{ request.object.a }}", "Equals", "x-{{ request.object.b }}"), "inside a longer text"),
    ]:
        c = kc.compile_policy(_policy(_rule(conditions)))[0]
        assert not c.objects and why in c.refused, c.refused


def test_a_values_file_sets_the_operation_and_anything_else_it_sets_is_said() -> None:
    rule = _rule(pattern={"a": "x"}, pre=_one("{{ request.operation || 'BACKGROUND' }}", "Equals", "UPDATE"))
    spec = {"results": [{"policy": "p", "rule": "r", "kind": "Probe", "resources": ["o"], "result": "fail"}]}
    values = {"policies": [{"name": "p", "resources": [{"name": "o", "values": {"request.operation": "UPDATE"}}]}]}
    assert kc.run_test(spec, [_policy(rule)], [_probe(a="y")], values)[0]["outcome"] == "ok"
    assert kc.run_test(spec, [_policy(rule)], [_probe(a="y")])[0]["outcome"] == "differs"
    values["policies"][0]["resources"][0]["values"]["request.object.a"] = "y"
    row = kc.run_test(spec, [_policy(rule)], [_probe(a="y")], values)[0]
    assert row["outcome"] == "not determined" and "values file" in row["why"]


def test_the_block_is_one_of_three_answers() -> None:
    made = cond.conditions(_one("{{ request.object.a }}", "Equals", "x"), kj.World(), kc._Names())
    answers = [cel.evaluate(made, {"object": o, "oldObject": None, "request": {}}) for o in ({"a": "x"}, {"a": 1}, {})]
    assert answers == [cond.TRUE, cond.FALSE, cond.ERROR]


def test_a_list_the_writer_makes_has_one_type() -> None:
    # The API server checks types when it stores a policy, and a list of a dyn and an int is no list to it. Five
    # objects of Kyverno's library were refused for `[dyn(null), 1]` before this.
    rule = {"name": "r", "match": PROBE, "validate": {"message": "no", "deny": {"conditions": {"all": [
        {"key": "{{ length(request.object.a) }}", "operator": "Equals", "value": 2},
        {"key": "{{ contains(request.object.b, 'x') }}", "operator": "Equals", "value": True},
    ]}}}}  # fmt: skip
    c = kc.compile_policy(_policy(rule))[0]
    assert c.objects, c.refused
    written = " ".join(v["expression"] for v in c.objects[0]["spec"].get("variables", []))
    written += " ".join(v["expression"] for v in c.objects[0]["spec"]["validations"])
    assert "[dyn(null), dyn(1)]" in written and "[dyn(null), 1]" not in written


def test_preconditions_on_a_cel_rule_are_not_dropped() -> None:
    # Found by a review: the rule was compiled without them, and the CEL alone decided.
    rule = {"name": "r", "match": PROBE,
            "preconditions": {"all": [{"key": "{{ request.object.a }}", "operator": "Equals", "value": "x"}]},
            "validate": {"cel": {"expressions": [{"expression": "object.b == 1"}]}}}  # fmt: skip
    c = kc.compile_policy(_policy(rule))[0]
    assert not c.objects and "preconditions on a validate.cel rule" in c.refused
