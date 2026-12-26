"""Kyverno's preconditions and deny conditions, compiled (G655).

The record in ``tests/data/kyverno_cli_conditions.json`` is what Kyverno 1.19.2's own command line said of made-up
rules on made-up objects; ``scripts/kyverno_parity.py --conditions`` writes it and CI asks Kyverno again.
"""

from __future__ import annotations

import copy
import json
import re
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
AUDITS, ENFORCES = {"failureAction": "Audit"}, {"failureAction": "Enforce"}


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
    about = {"name": "o", "namespace": "default", **fields.pop("metadata", {})}
    return {"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": about, **fields}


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
    assert words == {"pass", "fail", "skip", "error", "not matched"}
    assert sum(len(r["rules"]) * len(r["objects"]) for r in RECORD["rounds"]) > 8000


def test_what_kyverno_fails_or_ends_in_an_error_is_never_let_through() -> None:
    same = refused_more = compiled = 0
    for round_ in RECORD["rounds"]:
        for made in round_["rules"]:
            rule = {
                "name": "r",
                "match": PROBE,
                **{k: made[k] for k in ("context", "preconditions", "validate") if k in made},
            }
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
    # 380 at the time of the record: a map or a list put into a longer text, numbers Kyverno reads one way as a key
    # and another as a value, and texts with the words it reads its own errors by.
    assert compiled > 140 and same > 8100 and refused_more < 400, (compiled, same, refused_more)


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
    # An audited rule, also one of a policy that enforces another: the webhook asks the enforced rules alone before it
    # answers, so an error is reported and refuses nothing. Seen in a cluster.
    for policy in (_policy(rule, action="Audit"), _policy({**rule, "validate": {**rule["validate"], **AUDITS}})):
        policy["spec"]["rules"].append({**rule, "name": "enforced", "validate": {**rule["validate"], **ENFORCES}})
        audit, enforced = kc.compile_policy(policy)
        assert [o["metadata"]["name"] for o in audit.objects] == ["p.r", "p.r"]
        assert audit.objects[1]["spec"]["validationActions"] == ["Audit"]
        assert vap.decide(audit.objects[0], audit.objects[1:], vap.Request(_probe())).outcome == "audited"
        assert vap.decide(enforced.objects[0], enforced.objects[1:], vap.Request(_probe())).outcome == "denied"


def test_the_first_rule_is_the_first_of_those_the_webhook_asks_together() -> None:
    """The first rule reads the whole numbers of an object as floats and the ones after it as integers, so a rule that
    is not known to be the first is refused where that matters."""
    asked = {
        "validate": {"message": "no", "deny": {"conditions": _one("{{ request.object.a > `1` }}", "Equals", True)}}
    }
    first, second = ({"name": n, "match": PROBE, **copy.deepcopy(asked)} for n in ("r0", "r1"))
    first["validate"].update(AUDITS)
    mutate = {"name": "m", "match": PROBE, "mutate": {"patchStrategicMerge": {"a": 1}}}

    def written(*rules: Obj) -> str:
        policy = _policy(first)
        policy["spec"]["rules"] = [*rules]
        return json.dumps(kc.compile_policy(policy)[-1].objects[0]["spec"]["variables"])

    alone = written(second)
    assert written(first, second) == alone and written(mutate, second) == alone
    first["validate"].pop("failureAction")
    assert written(first, second) != alone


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
        ("somewhere.containers", "somewhere, which is not part of the request"),
        ("request.dryRun", "request.dryRun"),
        ("sum(request.object.a)", "the function sum"),
        ("length(request.object.a, request.object.b)", "length with 2 arguments"),
        ("to_string(request.object.a.*)", "order Kyverno leaves to chance"),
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


def test_a_key_that_would_itself_be_a_pattern_is_read_as_kyverno_reads_it_or_refused() -> None:
    """``AnyIn`` matches both ways: a key of ``*`` matches every allowed value, which lets a label of ``*`` past an
    allow-list in Kyverno. A star is followed; a question mark in a key is not, and the request is refused."""
    c = kc.compile_policy(_policy(_rule(_one("{{ request.object.a }}", "AnyNotIn", ["x", "y"]))), cli=True)[0]
    assert kc.status(c, vap.Request(_probe(a="*")))[0] == "pass"
    word, why = kc.status(c, vap.Request(_probe(a="?")))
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
    assert _says(held, cli=False, operation="DELETE", a="y", b="1") == "not matched"
    assert _says(held, cli=False, operation="DELETE", a="y") == "error"  # its preconditions are still read


def test_an_update_of_an_object_that_already_failed_is_let_through_only_where_that_can_be_told() -> None:
    rule = _rule(_one("{{ request.object.a }}", "Equals", "x"))
    assert _says(rule, cli=False, operation="UPDATE", old=_probe(a="x"), a="x") == "skip"
    assert _says(rule, cli=False, operation="UPDATE", old=_probe(a="y"), a="x") == "fail"
    # A field of the old object is not there on Kyverno's second reading, which then ends in an error, and no failure.
    changed = _rule(_one("{{ request.object.a }}", "NotEquals", "{{ request.oldObject.a }}"))
    assert _says(changed, cli=False, operation="UPDATE", old=_probe(a="y"), a="x") == "fail"
    assert _says(changed, cli=False, operation="UPDATE", old=_probe(a="x"), a="x") == "pass"


def test_what_kyvernos_own_check_of_a_policy_refuses_is_not_compiled() -> None:
    for conditions, why in [
        (_one("{{ 'a' }}", "Equals", "a"), "does not take"),
        ({"all": [{"key": "{{ request.object.a }}", "operator": "Equals"}]}, "without a key, an operator or a value"),
        (_one("{{ request.object.a }}", "Sounds", "a"), "the operator Sounds"),
        (_one("{{ request.object.a }}", "Equals", "x-$(../b)"), "a reference $( )"),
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


# -- found by a review of the compiler ---------------------------------------------------------------------------------


def _webhook(policy: Obj, new: Obj | None, old: Obj | None = None, operation: str = "CREATE") -> dict[str, str]:
    """By rule, what the objects a policy is compiled to answer together."""
    out = {}
    for c in kc.compile_policy(policy):
        assert c.objects, c.refused
        policies = [o for o in c.objects if o["kind"] == "ValidatingAdmissionPolicy"]
        bindings = [o for o in c.objects if o["kind"] == "ValidatingAdmissionPolicyBinding"]
        out[c.rule] = vap.decide_all(policies, bindings, vap.Request(new, old=old, operation=operation)).outcome
    return out


LONG = {"all": [{"key": "{{ length(request.object.data.a) > `0` }}", "operator": "Equals", "value": True}]}


def test_an_update_on_which_the_rule_ends_in_an_error_is_not_let_through_for_what_the_old_object_was() -> None:
    # CEL's `error || true` is true: the old object's failure must not be asked for beside the error.
    policy = _policy(_rule(LONG))
    failed, fails, no_text = _probe(data={"a": "x"}), _probe(data={"a": "y"}), _probe(data={"b": "y"})
    assert _webhook(policy, failed) == {"r": "denied"}
    assert _webhook(policy, no_text) == {"r": "denied"}
    assert _webhook(policy, fails, failed, "UPDATE") == {"r": "allowed"}
    assert _webhook(policy, no_text, failed, "UPDATE") == {"r": "denied"}


def test_an_error_inside_a_larger_expression_is_an_error_the_rule_can_end_in() -> None:
    assert _webhook(_policy(_rule(LONG)), _probe(data={"b": "y"})) == {"r": "denied"}
    # A pattern's preconditions are read on DELETE.
    for asked in (
        "length(request.object.a) > `0`",
        "!(length(request.object.a))",
        "[length(request.object.a)][0]",
        "length(request.object.a) == `1` && 'x'",
        "request.object.b || length(request.object.a)",
    ):
        rule = _rule(pre=_one("{{ " + asked + " }}", "Equals", True), pattern={"b": "x"})
        gone = _webhook(_policy(rule), None, _probe(c=1), "DELETE")
        assert gone == {"r": "denied"}, asked


def test_an_empty_any_is_lost_in_the_rules_kyverno_writes_for_controllers() -> None:
    rule = _rule({"any": [], "all": [{"key": "{{ request.object.spec.containers[].image }}", "operator": "AnyIn",
                                      "value": ["nginx*"]}]})  # fmt: skip
    rule["match"] = {"any": [{"resources": {"kinds": ["Pod"]}}]}
    spec = {"containers": [{"name": "c", "image": "nginx"}]}
    about = {"name": "d", "namespace": "default"}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": about, "spec": spec}
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": about,
        "spec": {"template": {"spec": spec}},
    }
    made = kc.compile_policy(_policy(rule))
    said = {o["kind"]: {c.rule: kc.status(c, vap.Request(o))[0] for c in made} for o in (pod, deployment)}
    assert said["Pod"]["r"] == "pass"  # an empty `any` never holds
    assert said["Deployment"]["autogen-r"] == "fail"  # one that is not there does
    assert "any" in rule["validate"]["deny"]["conditions"]  # and the policy itself is left as it was


def test_a_rule_for_controllers_is_the_first_to_run_only_where_no_written_rule_looks_at_one() -> None:
    # After the first rule Kyverno holds a whole number of the object as an integer, whose text is 1000000 and no
    # longer 1e+06, so whether AnyIn finds it in a list turns on which rule ran before.
    many = _rule(_one("{{ request.object.spec.n }}", "AnyNotIn", ["1e+06", "2e+06"]))
    many["match"] = {"any": [{"resources": {"kinds": ["Pod"]}}]}
    any_kind = _rule(pattern={"metadata": {"name": "?*"}}, name="other")
    any_kind["match"] = {"any": [{"resources": {"kinds": ["Deployment"]}}]}
    alone, beside = _policy(many), _policy(many)
    beside["spec"]["rules"] = [many, any_kind]

    deployment = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d", "namespace": "default"},
                  "spec": {"template": {"spec": {"n": 1000000}}}}  # fmt: skip

    def says(policy: Obj) -> str:
        c = next(c for c in kc.compile_policy(policy) if c.rule == "autogen-r")
        return kc.status(c, vap.Request(deployment))[0]

    assert (says(alone), says(beside)) == ("pass", "fail")


def test_each_condition_is_a_variable_so_that_no_expression_is_longer_than_a_server_takes() -> None:
    fields = [f"f{i}" for i in range(12)]
    same = [
        {
            "key": f"{{{{ request.object.spec.{f} }}}}",
            "operator": "NotEquals",
            "value": f"{{{{ request.oldObject.spec.{f} }}}}",
        }
        for f in fields
    ]
    c = kc.compile_policy(_policy(_rule({"any": same})))[0]
    parts = c.objects[0]["spec"]["variables"]
    assert len(parts) > 12 and max(len(v["expression"]) for v in parts) < kc.MAX_EXPRESSION
    old = _probe(spec=dict.fromkeys(fields, "a"))
    assert _webhook(_policy(_rule({"any": same})), old, old, "UPDATE") == {"r": "allowed"}
    new = _probe(spec={**old["spec"], "f11": "b"})
    assert _webhook(_policy(_rule({"any": same})), new, old, "UPDATE") == {"r": "denied"}
    long = _one("{{ request.object.a || '" + "x" * 120_000 + "' }}", "Equals", "y")
    assert "characters, where an API server takes" in str(kc.compile_policy(_policy(_rule(long)))[0].refused)


@pytest.mark.parametrize(
    ("key", "why"),
    [("(" * 3000 + "request.object.a" + ")" * 3000, "nested too deeply"),
     ("request.object.a" + "[]" * 3000, "nested too deeply"),
     ("request.object.a[" + "9" * 40 + "]", "past what an integer holds"),
     ("request.object.a == `" + "9" * 401 + "`", "past what a float holds"),
     (" || ".join(["request.object.a"] * 3000), "nested too deeply")],
)  # fmt: skip
def test_what_cannot_be_read_is_not_compiled_and_ends_nothing_else(key: str, why: str) -> None:
    odd, plain = _rule(_one("{{ " + key + " }}", "Equals", "x")), _rule(_one("{{ request.object.a }}", "Equals", "x"))
    first, second = kc.compile_policy(_policy(odd))[0], kc.compile_policy(_policy(plain))[0]
    assert not first.objects and why in str(first.refused), first.refused
    assert second.objects


def test_a_number_that_is_past_what_a_float_holds_is_not_compiled() -> None:
    assert "past what a float holds" in str(kc.compile_policy(_policy(_rule(_one(10**401, "Equals", "x"))))[0].refused)


@pytest.mark.parametrize("operator", ["equals", "ANYIN", "anyNotIn", "notequals"])
def test_an_operator_in_other_letters_is_none_to_kyvernos_check(operator: str) -> None:
    c = kc.compile_policy(_policy(_rule(_one("{{ request.object.a }}", operator, "x"))))[0]
    assert f"the operator {operator}" in str(c.refused)


@pytest.mark.parametrize(
    ("value", "taken"),
    [("CREATE", True), (["CREATE", "UPDATE"], True), ("{{ request.object.a }}", True), ("FOO", False),
     (["CREATE", "x"], False), (1, False), (["CREATE", 1], False), ("create", False)],
)  # fmt: skip
def test_the_operation_is_held_to_operations_only(value: Any, taken: bool) -> None:
    operator = "Equals" if isinstance(value, str) else "AnyIn"
    c = kc.compile_policy(_policy(_rule(_one("{{request.operation}}", operator, value))))[0]
    assert bool(c.objects) is taken, c.refused


def test_the_keys_of_a_map_are_not_held_to_a_list_in_an_order() -> None:
    for asked in ("keys(request.object.a)", "[keys(request.object.a)]", "values(request.object.a)"):
        c = kc.compile_policy(_policy(_rule(_one("{{ " + asked + " }}", "Equals", ["a", "b"]))))[0]
        assert "order Kyverno leaves to chance" in str(c.refused), asked
        # One of them by its place is followed where they are all the same, and refused where they are not.
        by_place = kc.compile_policy(_policy(_rule(_one("{{ values(request.object.a)[0] }}", "Equals", "x"))))[0]
        says = [
            kc.status(by_place, vap.Request(_probe(a=a)))
            for a in ({"p": "x"}, {"p": "x", "q": "x"}, {"p": "x", "q": "y"})
        ]
        assert [w for w, _ in says] == ["fail"] * 3 and "cannot tell" in says[2][1]
        assert not any("cannot tell" in why for _, why in says[:2])
        assert kc.compile_policy(_policy(_rule(_one("{{ " + asked + " }}", "Equals", []))))[0].objects
        assert kc.compile_policy(_policy(_rule(_one("{{ " + asked + " }}", "AnyIn", ["a", "b"]))))[0].objects


def test_an_error_of_a_function_goes_as_far_as_kyverno_lets_it() -> None:
    # A flatten and the left of a filter take any error for null; everything else hands it up, and the rule ends in it.
    inner = "length(request.object.a) > `0`"
    for asked, ends in ((inner, "error"), (f"[{inner}][]", "pass"), (f"[{inner}][?@]", "pass"),
                        (f"!({inner})", "error"), (f"({inner}) || 'x'", "error"),
                        (f"request.object.c || ({inner})", "error"),
                        (f"'x' || ({inner})", "pass"), (f"request.object.c && ({inner})", "pass"),
                        (f"'x' && ({inner})", "error"), (f"[{inner}] | [0]", "error"),
                        (f"request.object.list[*].[{inner}]", "error"),
                        ("request.object.list[*].length(@)", "error"), ("request.object.list[].length(@)[]", "pass"),
                        ("request.object.list[?length(@) > `1`]", "error")):  # fmt: skip
        rule = _rule(_one("{{ " + asked + " }}", "Equals", "never"))
        assert _says(rule, list=["ab", 5]) == ends, asked
        assert _says(rule, cli=False, list=["ab", 5]) == ends, asked


def test_a_values_file_makes_the_request_and_a_rules_own_values_only_what_is_read() -> None:
    changed = _one("{{ request.object.a }}", "NotEquals", "{{ request.oldObject.a }}")
    policy = _policy(_rule(changed))
    expected = {"policy": "p", "rule": "r", "kind": "Probe", "resources": ["o"], "result": "pass"}

    def got(values: Obj, **entry: Any) -> str:
        return str(kc.run_test({"results": [{**expected, **entry}]}, [policy], [_probe(a="x")], values)[0]["got"])

    def of(part: str, name: str, operation: str) -> Obj:
        return {"policies": [{"name": "p", part: [{"name": name, "values": {"request.operation": operation}}]}]}

    # Updated, the object is its own old one. Made, there is no old one, and the rule ends in an error.
    assert got({}) == "error"
    assert got({"globalValues": {"request.operation": "UPDATE"}}) == "pass"
    assert got(of("resources", "o", "UPDATE")) == "pass"
    assert got({}, operation="UPDATE") == "pass"
    assert got({"globalValues": {"request.operation": "UPDATE"}}, operation="CREATE") == "error"
    assert got(of("rules", "r", "UPDATE")) == "error"  # a variable of that name, and the object is still being made
    said = _policy(_rule(_one("{{ request.operation }}", "Equals", "DELETE")))
    entry = {"results": [{**expected, "result": "fail"}]}
    assert kc.run_test(entry, [said], [_probe(a="x")], of("rules", "r", "DELETE"))[0]["outcome"] == "ok"
    assert (
        kc.run_test(entry, [said], [_probe(a="x")], {"globalValues": {"request.operation": "CONNECT"}})[0]["got"]
        == "pass"
    )


def test_a_rule_with_preconditions_never_forgives_an_object_that_was_already_wrong() -> None:
    # Kyverno 1.19 hands the preconditions to its second reading in a form that reading does not take, so the old
    # object is never matched. Its command line says "fail" where it says "skip" of the same rule without them.
    deny = _one("{{ request.object.a }}", "Equals", "bad")
    bad = _probe(a="bad")
    assert _webhook(_policy(_rule(deny)), bad, bad, "UPDATE") == {"r": "allowed"}
    for pre in (_one("{{ request.object.a }}", "Equals", "bad"), {}, []):
        assert _webhook(_policy(_rule(deny, pre=pre)), bad, bad, "UPDATE") == {"r": "denied"}, pre
        assert _webhook(_policy(_rule(pre=pre, pattern={"a": "x"})), bad, bad, "UPDATE") == {"r": "denied"}, pre
    c = kc.compile_policy(_policy(_rule(deny, pre={})))[0]
    assert any("Kyverno 1.19 refuses it for any rule with preconditions" in n for n in c.notes)


def test_the_old_object_is_a_map_with_nothing_in_it_where_kyverno_reads_the_rule_again() -> None:
    by_default = _one("{{ request.oldObject.a || 'none' }}", "Equals", "none")
    old = _probe(a="x")
    # Made, the object has no old one and fails; updated, it has one and passes; without `a` it failed before too.
    assert _webhook(_policy(_rule(by_default)), old) == {"r": "denied"}
    assert _webhook(_policy(_rule(by_default)), old, old, "UPDATE") == {"r": "allowed"}
    assert _webhook(_policy(_rule(by_default)), _probe(), _probe(), "UPDATE") == {"r": "allowed"}
    whole = kc.compile_policy(_policy(_rule(_one("{{ request.oldObject }}", "Equals", "x"))))[0]
    assert any("request as a value" in n and "already broke this rule is refused" in n for n in whole.notes)


OPERATIONS = json.loads((Path(__file__).parent / "data" / "kyverno_cli_operations.json").read_text(encoding="utf-8"))


def test_what_kyverno_says_of_an_update_and_a_deletion_is_said_here() -> None:
    same = more = compiled = 0
    for round_ in OPERATIONS["rounds"]:
        for made in round_["rules"]:
            rule = {
                "name": "r",
                "match": PROBE,
                **{k: made[k] for k in ("context", "preconditions", "validate") if k in made},
            }
            c = kc.compile_policy(_policy(rule, action=made["action"]), cli=True)[0]
            compiled += bool(c.objects)
            for operation, answers in made["kyverno"].items() if c.objects else ():
                for fields, theirs in zip(round_["objects"], answers, strict=True):
                    mine, why = kc.status(c, kc.test_request(_probe(**fields), operation, None))
                    if theirs is None or mine == theirs:
                        same += 1
                        continue
                    words = operation == "UPDATE" and theirs == "skip" and "anchor" in json.dumps(fields)
                    assert mine in {"fail", "error"} and ("cannot tell" in why or words), (made, fields, theirs, mine)
                    more += 1
    assert compiled > 180 and same > 9000 and more < 520, (compiled, same, more)


def test_a_number_past_64_bits_in_a_later_rule_is_read_and_not_an_overflow() -> None:
    first = _rule(pattern={"metadata": {"name": "?*"}}, name="first")
    policy = _policy(first)
    policy["spec"]["rules"].append(_rule(_one("{{ request.object.a }}", "Equals", "{{ request.object.b }}")))
    later = kc.compile_policy(policy)[1]
    word, why = kc.status(later, vap.Request(_probe(a=1e21, b="1e+21")))
    assert "overflow" not in why, (word, why)


# -- numbers written in a policy ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "operator", "value", "first", "later"),
    [
        # Kyverno's command line says the same of the first column. A single number is a float to Kyverno, 1e+06, and
        # one in a list the integer 1000000; one of the object is a float until the first rule has run.
        (1000000, "AnyIn", [1000000], "pass", "pass"),
        ("1000000", "AnyIn", [1000000], "fail", "fail"),
        ("1e+06", "AnyIn", [1000000], "pass", "pass"),
        ("1e+06", "AnyIn", 1000000, "fail", "fail"),
        ([1000000], "AnyIn", ["1000000"], "fail", "fail"),
        ("{{ request.object.uid }}", "AnyIn", [1000650000], "pass", "cannot tell"),
        ("{{ request.object.uid }}", "AnyNotIn", [1000650000], "fail", "cannot tell"),
        ("{{ request.object.ports }}", "AnyIn", [80], "fail", "fail"),
        ("{{ request.object.ports }}", "Equals", [80, 443], "pass", "cannot tell"),
        ("{{ request.object.ports }}", "NotEquals", [80, 443], "fail", "cannot tell"),
        ("{{ request.object.ports }}", "Equals", [80, 444], "pass", "pass"),
        ("{{ request.object.map }}", "Equals", {"a": 1}, "pass", "cannot tell"),
        ("{{ request.object.names }}", "Equals", ["a", "b"], "fail", "fail"),
        ("{{ request.object.parts }}", "Equals", [1.5, "a"], "fail", "fail"),
        ("{{ request.object.uid }}", "Equals", 1000650000, "fail", "fail"),
        ([1, "a"], "Equals", [1, "a"], "fail", "fail"),
        ([1, "a"], "NotEquals", [1.5, "a"], "fail", "fail"),
    ],
)
def test_a_number_in_a_list_of_a_policy_is_an_integer_and_one_by_itself_is_not(
    key: Any, operator: str, value: Any, first: str, later: str
) -> None:
    o = _probe(uid=1000650000, ports=[80, 443], map={"a": 1}, names=["a", "b"], parts=[1.5, "a"])
    rule = _rule(_one(key, operator, value))
    behind = _policy(_rule(pattern={"metadata": {"name": "?*"}}, name="z"))
    behind["spec"]["rules"].append(rule)
    for policy, wanted in ((_policy(rule), first), (behind, later)):
        word, why = kc.status(kc.compile_policy(policy)[-1], vap.Request(o))
        assert ("cannot tell" if "cannot tell" in why else word) == wanted, why
    assert kc.status(kc.compile_policy(_policy(rule), cli=True)[0], vap.Request(o))[0] == first


def test_a_list_that_can_never_be_found_is_said_when_the_policy_is_compiled() -> None:
    def notes(operator: str, value: Any) -> list[str]:
        c = kc.compile_policy(_policy(_rule(_one("{{ request.object.a }}", operator, value))))[0]
        return [n for n in c.notes if "finds no number of an object equal" in n]

    assert notes("Equals", [80, 443]) and notes("AnyNotIn", [1000650000]) and notes("NotEquals", {"a": 1})
    assert not notes("AnyIn", [80, 443]) and not notes("Equals", ["80"]) and not notes("Equals", 80)


def test_two_literals_have_one_answer_and_no_expression_is_stored_for_it() -> None:
    # The API server works out what is constant when it stores a policy, and duration("a") is then an error.
    c = kc.compile_policy(_policy(_rule(_one("a", "AnyIn", "1h-2h"))))[0]
    assert "duration" not in json.dumps(c.objects) and kc.status(c, vap.Request(_probe()))[0] == "pass"
    c = kc.compile_policy(_policy(_rule(_one("90m", "AnyIn", "1h-2h"))))[0]
    assert kc.status(c, vap.Request(_probe()))[0] == "fail"


@pytest.mark.parametrize("operator", ["DurationGreaterThanOrEquals", "DurationLessThan", "GreaterThan", "LessThan"])
@pytest.mark.parametrize("value", [1e21, "1e21", 9.1e9, "1e400", 90, "90.5", -30])
def test_a_number_past_what_a_duration_holds_is_no_constant_the_server_fails_on(operator: str, value: Any) -> None:
    # Kubernetes 1.35 stored no policy for DurationGreaterThanOrEquals and 1e+21: "integer overflow".
    for a, b in [("{{ request.object.a }}", value), (value, "{{ request.object.a }}")]:
        c = kc.compile_policy(_policy(_rule(_one(a, operator, b))))[0]
        assert c.objects, c.refused
        for v in c.objects[0]["spec"]["variables"]:
            assert cel.constant_fault(v["expression"]) == ""
    c = kc.compile_policy(_policy(_rule(_one("{{ request.object.a }}", "DurationGreaterThanOrEquals", 90.7))))[0]
    assert [kc.status(c, vap.Request(_probe(a=a)))[0] for a in ("90s", "89s", 90, 89.9, "x")] == [
        "fail", "pass", "fail", "pass", "pass"]  # fmt: skip


def test_a_list_of_lists_is_flattened_without_a_function_only_newer_api_servers_have() -> None:
    """`flatten`, `lists.range` and their like are taken in a new policy from Kubernetes 1.35 on (an API server takes
    what the one before it had), and a cluster of 1.33 turned eight policies of the library down for them."""
    texts = _one("{{ request.object.a[].b[] || `[]` }}", "AnyIn", ["x"])
    held = kc.compile_policy(_policy(_rule(texts)))[0]
    newer = re.compile(r"\.(flatten|distinct|reverse|sort|sortBy|slice|first|last)\(|lists\.range\(")
    recorded = [{"name": "r", "match": PROBE, **{k: v for k, v in rule.items() if k not in {"kyverno", "name"}}}
                for round_ in RECORD["rounds"] for rule in round_["rules"]]  # fmt: skip
    for rule in [*recorded, _rule(texts)]:
        for c in kc.compile_policy(_policy(rule)):
            assert not newer.search(json.dumps(c.objects)), rule

    def says(lists: list[Any]) -> str:
        return kc.status(held, vap.Request(_probe(a=[{"b": b} for b in lists])))[0]

    # A role can have more rules than are taken one by one: their texts are followed however many there are.
    many = [["a", "b"], [], ["c"]] * 40
    assert says(many) == "pass" and says([*many, ["x"]]) == "fail"
    assert says([["a"]] * 32) == "pass" and says([["a"]] * 31 + [["x"]]) == "fail"
    word, why = kc.status(held, vap.Request(_probe(a=[{"b": [{"k": "v"}]}] * 40)))
    assert word == "fail" and "cannot tell" in why  # refused on purpose, and no maps are lost on the way
    assert says([[], []]) == "pass" and says([]) == "pass"


def test_a_deletion_is_refused_where_a_precondition_reads_what_cannot_be_told() -> None:
    """A run against Kyverno's webhook found it: the object that goes holds a text with a variable in it, Kyverno works
    that out as well and has an error, and the policy written for the rule was not asked about deletions at all."""
    asks = _one("{{ request.object.[a, b] || '1' }}", "LessThan", [])
    rule = {"name": "r", "match": _rule(asks)["match"], "preconditions": asks,
            "validate": {"message": "no", "pattern": {"=(b)": ["1.0"]}}}  # fmt: skip
    assert _webhook(_policy(rule), None, _probe(b="x{{ request.object.a }}", d=2), "DELETE") == {"r": "denied"}
    assert _webhook(_policy(rule), None, _probe(b="x", d=2), "DELETE") == {"r": "allowed"}
    # Where nothing of the object is read nothing can be untold, and the policy is not asked about a deletion.
    plain = {**rule, "preconditions": _one("{{ request.operation }}", "Equals", "CREATE")}
    asked = kc.compile_policy(_policy(plain))[0].objects[0]["spec"]["matchConstraints"]["resourceRules"][0]
    assert asked["operations"] == ["CREATE", "UPDATE"]


@pytest.mark.parametrize(
    ("text", "theirs"),
    [("k", "fail"), ("a\nc", "error"), ("a\tc", "error"), ('a"c', "error"), ("a\u0001", "error"), ("none", "error"),
     ("é", "fail")],
)  # fmt: skip
def test_a_text_put_between_the_quotes_of_a_key_is_read_as_json(text: str, theirs: str) -> None:
    """Asked of Kyverno 1.19.2's own packages, after a run on a new seed: a line break between the quotes of a name is
    an error of the rule, and in a text in single quotes it is a line break."""
    deny = _rule(_one('{{ request.object.b."{{to_string(request.object.a)}}" }}', "Equals", 1))
    said = _says(deny, a=text, b={"k": 1, "a\nc": 1, 'a"c': 1, "é": 1})
    assert said == theirs or (theirs == "error" and said == "fail"), said  # an error refuses, and so does "cannot tell"
    plain = _rule(_one("{{ request.object.a == '{{ request.object.a }}' }}", "Equals", True))
    assert _says(plain, a=text) == "fail"


def test_a_policy_an_api_server_may_not_check_in_time_is_said_to_be_one() -> None:
    def notes(many: int) -> list[str]:
        loops = [{"list": f"request.object.{k}", "pattern": {f"k{i}": "a*|b*|1-5|!c" for i in range(4)}}
                 for k in ("a", "b")[:many]]  # fmt: skip
        rule: Obj = {"name": "r", "match": PROBE, "validate": {"message": "no", "foreach": loops}}
        c = kc.compile_policy(_policy(rule))[0]
        assert c.objects, c.refused
        return [n for n in c.notes if "characters of CEL" in n]

    assert "some seconds" in notes(1)[0]
    assert "34 seconds" in notes(2)[0] and "--dry-run=server" in notes(2)[0]
