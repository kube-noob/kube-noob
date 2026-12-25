"""Kyverno's legacy validate rules, compiled to ValidatingAdmissionPolicies that decide the same (G649).

The first test replays what the Kyverno 1.19.2 command line said of 200 made-up rules on 60 made-up objects each
(`tests/data/kyverno_cli_answers.json`, written by `scripts/kyverno_parity.py --record`). The rest holds the compiler to
what Kyverno's source says of matching, of the rules it writes for pod controllers, and of an update of an object that
was already wrong, and to what the admission webhook does differently from the command line.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob.cli import main

Obj = dict[str, Any]
RECORD = json.loads((Path(__file__).parent / "data" / "kyverno_cli_answers.json").read_text(encoding="utf-8"))
PROBE = {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]}
_PODS = {"any": [{"resources": {"kinds": ["Pod"]}}]}


def _policy(*rules: Obj, action: str = "Enforce", **more: Any) -> Obj:
    spec = {"validationFailureAction": action, "background": True, "rules": list(rules), **more.pop("spec", {})}
    meta = {"name": more.pop("name", "p"), **more.pop("metadata", {})}
    return {"apiVersion": "kyverno.io/v1", "kind": more.pop("kind", "ClusterPolicy"), "metadata": meta, "spec": spec}


def _rule(validate: Obj, match: Obj | None = None, name: str = "r", **more: Any) -> Obj:
    return {"name": name, "match": match or PROBE, "validate": {"message": "no", **validate}, **more}


def _probe(**fields: Any) -> Obj:
    return {"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": {"name": "o", "namespace": "default"}, **fields}


def _pod(spec: Obj | None = None, **meta: Any) -> Obj:
    about = {"name": "web", "namespace": "shop", **meta}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": about,
            "spec": spec or {"containers": [{"name": "c", "image": "nginx:1.27"}]}}  # fmt: skip


def _one(policy: Obj, cli: bool = False) -> kc.Compiled:
    made = kc.compile_policy(policy, cli=cli)
    assert len(made) == 1, [c.rule for c in made]
    return made[0]


def _says(pattern: Any, cli: bool = False, any_pattern: bool = False, **fields: Any) -> str:
    how = {"anyPattern": pattern} if any_pattern else {"pattern": pattern}
    c = _one(_policy(_rule(how)), cli)
    assert c.objects, c.refused
    return kc.status(c, vap.Request(_probe(**fields)))[0]


# -- held to Kyverno's own command line --------------------------------------------------------------------------------


def test_the_record_is_of_kyverno_1_19() -> None:
    assert RECORD["kyverno"].startswith("1.19.")
    assert sum(len(r["rules"]) * len(r["objects"]) for r in RECORD["rounds"]) == 12000
    words = {w for r in RECORD["rounds"] for row in r["kyverno"] for w in row}
    assert words == {"pass", "fail", "skip", "error"}


def test_what_kyverno_fails_is_never_let_through() -> None:
    same = let_through = refused_more = not_compiled = 0
    for round_ in RECORD["rounds"]:
        rules = [_rule(v, name=f"r{i}") for i, v in enumerate(round_["rules"])]
        compiled = {c.rule: c for c in kc.compile_policy(_policy(*rules), cli=True)}
        for i, theirs_row in enumerate(round_["kyverno"]):
            c = compiled[f"r{i}"]
            if not c.objects:
                not_compiled += 1
                continue
            for fields, theirs in zip(round_["objects"], theirs_row, strict=True):
                mine, why = kc.status(c, vap.Request(_probe(**fields)))
                if mine == theirs:
                    same += 1
                elif theirs in {"fail", "error"} and mine not in {"fail", "error"}:
                    let_through += 1
                else:
                    # The compiled rule refuses where it cannot tell how Kyverno reads a value, and says so.
                    assert mine == "fail" and ("cannot tell" in why or "conversion error" in why), (mine, theirs, why)
                    refused_more += 1
    assert let_through == 0
    assert same > 11000 and refused_more < 40, (same, refused_more)
    # a number in a pattern that is past what a float holds exactly, and a text such as 1e3, which Kyverno's reader
    # of YAML takes for a number when it is written without quotes
    assert not_compiled == 8


# -- one value against one pattern: the webhook and the command line ---------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "value", "webhook", "command_line"),
    [
        ("?", 5, "pass", "fail"),  # the webhook holds 5 as an integer, written 5; the command line as 5E+00
        ("8*", 8080, "pass", "pass"),  # ...which still starts with 8
        ("*80", 8080, "pass", "fail"),
        ("0s", 0, "pass", "fail"),  # of the integers only 0 is also a duration
        ("<=1h", 0, "pass", "fail"),
        (">0", 1000, "pass", "pass"),
        ("1-65535", 8080, "pass", "pass"),
        ("!0", 0, "fail", "fail"),
        ("<=100m", "50m", "pass", "pass"),
        ("<=100m", "1", "fail", "fail"),  # 100m is a tenth of a CPU, and also a hundred minutes
        ("<1Gi", "512Mi", "pass", "pass"),
        ("nginx:*", "nginx:1.27", "pass", "pass"),
        ("!*:latest", "nginx:latest", "fail", "fail"),
        ("a | b", "b", "pass", "pass"),
        (">1 & <5", 3, "pass", "pass"),
        ("false", False, "pass", "pass"),
        ("0", None, "pass", "pass"),  # a missing value is read as 0 for a quantity
        (None, "", "pass", "pass"),
        (None, {}, "fail", "fail"),
        (None, [], "pass", "pass"),  # a list is held to the pattern value by value, and this one has none
        (1, "1", "pass", "pass"),
        (1, "1.0", "fail", "fail"),  # a whole number of a pattern is an integer, and "1.0" is no integer
        (1.5, "1.5", "pass", "pass"),
        (True, "true", "fail", "fail"),
    ],
)
def test_one_value_against_one_pattern(pattern: Any, value: Any, webhook: str, command_line: str) -> None:
    if pattern is not None:  # a null as a value is not compiled for admission: see the test of that below
        assert _says({"a": pattern}, a=value) == webhook
    assert _says({"a": pattern}, cli=True, a=value) == command_line


def test_the_numbers_of_an_any_pattern_are_floats() -> None:
    assert _says({"a": 1}, a="1.0") == "fail"
    assert _says([{"a": 1}], any_pattern=True, a="1.0") == "pass"
    assert _says([{"a": 1}, {"b": 2}], any_pattern=True, b=2) == "pass"
    assert _says([{"a": 1}, {"b": 2}], any_pattern=True, b=3) == "fail"
    assert _says([{"(a)": 1, "b": 2}, {"<(c)": 1, "b": 3}], any_pattern=True, b=2, c=2) == "skip"


def test_a_value_kyverno_reads_in_a_way_cel_cannot_follow_is_refused_and_said_so() -> None:
    c = _one(_policy(_rule({"anyPattern": [{"a": 16}]})))
    word, why = kc.status(c, vap.Request(_probe(a="0x1p4")))  # Go reads this text as the float 16
    assert word == "fail" and "cannot tell how Kyverno" in why
    assert kc.status(c, vap.Request(_probe(a="16")))[0] == "pass"


# -- anchors -----------------------------------------------------------------------------------------------------------


def test_anchors() -> None:
    assert _says({"=(a)": "x"}) == "pass"  # equality: only where the key is there
    assert _says({"=(a)": "x"}, a="y") == "fail"
    assert _says({"X(a)": "null"}, a=1) == "fail"  # negation: the key must not be there
    assert _says({"X(a)": "null"}) == "pass"
    assert _says({"(a)": "x", "b": "yes!"}, b="n") == "skip"  # conditional: the rest counts only where it holds
    assert _says({"(a)": "x", "b": "yes!"}, a="x", b="n") == "fail"
    assert _says({"<(a)": "x", "b": "yes!"}, b="yes!") == "pass"  # global: absent is no reason to skip
    assert _says({"<(a)": "x", "b": "yes!"}, a="z", b="n") == "skip"
    assert _says({"^(a)": [{"k": "x"}]}, a=[{"k": "n"}, {"k": "x"}]) == "pass"  # existence: one element is enough
    assert _says({"^(a)": [{"k": "x"}]}, a=[{"k": "n"}]) == "fail"
    assert _says({"a": [{"(k)": "x", "v": 1}]}, a=[{"k": "n", "v": 2}, {"k": "x", "v": 1}]) == "pass"
    assert _says({"a": [{"(k)": "x", "v": 1}]}, a=[{"k": "n", "v": 2}]) == "skip"  # no element applied
    assert _says({"a": "*"}, a=0) == "pass"
    assert _says({"a": "*"}) == "fail"


def test_a_failure_where_an_anchors_key_was_nowhere_is_what_kyverno_calls_an_error() -> None:
    pattern = {"^(d)": [{"k": "x"}], "b": "yes!"}
    assert _says(pattern, d=[{"k": "x"}], b="n") == "fail"
    assert _says(pattern, b="n") == "error"  # the object has no `d`, and something else failed
    assert _says(pattern, b="yes!") == "pass"
    # ...and only the elements Kyverno walked before it stopped count
    walked = {"a": [{"^(k)": [{"j": 1}], "v": 1}]}
    assert _says(walked, a=[{"k": [{"j": 1}], "v": 1}, {"v": 2}]) == "fail"
    assert _says(walked, a=[{"v": 2}, {"k": [{"j": 1}], "v": 1}]) == "error"


def test_an_error_refuses_where_the_rule_is_enforced_and_is_recorded_where_it_only_audits() -> None:
    """Kyverno's webhook asks the enforced rules of a policy alone before it answers, whatever else the policy holds
    (``policycache.filterPolicies``). A cluster showed it: an audited rule that ends in an error refuses nothing."""
    pattern = {"^(d)": [{"k": "x"}], "b": "yes!"}
    failing, erring = _probe(d=[{"k": "x"}], b="n"), _probe(b="n")
    other = _rule({"pattern": {"a": "x"}, "failureAction": "Enforce"}, name="other")
    audited = _rule({"pattern": pattern, "failureAction": "Audit"})
    for policy in (_policy(audited), _policy(audited, action="Audit"), _policy(audited, other, action="Audit")):
        c = kc.compile_policy(policy)[0]
        assert [o["spec"].get("validationActions") for o in c.objects] == [None, ["Audit"]]
        for o in (failing, erring):
            assert vap.decide(c.objects[0], c.objects[1:], vap.Request(o)).outcome == "audited"
    enforced = _policy(_rule({"pattern": pattern, "failureAction": "Enforce"}), action="Audit")
    ignoring = _policy(_rule({"pattern": pattern}), spec={"failurePolicy": "Ignore"})
    for policy, said in ((enforced, "denied"), (ignoring, "allowed")):
        c = kc.compile_policy(policy)[0]
        assert vap.decide(c.objects[0], c.objects[1:], vap.Request(erring)).outcome == said
        assert vap.decide(c.objects[0], c.objects[1:], vap.Request(failing)).outcome == "denied"


# -- which requests a rule looks at ------------------------------------------------------------------------------------


def _looks(match: Obj, o: Obj, exclude: Obj | None = None, **request: Any) -> str:
    rule = _rule({"pattern": {"metadata": {"name": "never-this-name"}}}, match)
    if exclude:
        rule["exclude"] = exclude
    policy = _policy(rule, metadata={"annotations": {AUTOGEN: "none"}}, spec={"background": False})
    return kc.status(_one(policy), vap.Request(o, **request))[0]


AUTOGEN = "pod-policies.kyverno.io/autogen-controllers"
SHOP = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop", "labels": {"team": "a"}}}


def test_match_and_exclude() -> None:
    pods = {"any": [{"resources": {"kinds": ["Pod"]}}]}
    assert _looks(pods, _pod()) == "fail"
    assert _looks(pods, {**_pod(), "kind": "Service"}) == "not matched"
    assert _looks({"any": [{"resources": {"kinds": ["Pod"], "namespaces": ["sh*"]}}]}, _pod()) == "fail"
    assert _looks({"any": [{"resources": {"kinds": ["Pod"], "namespaces": ["prod-*"]}}]}, _pod()) == "not matched"
    assert _looks({"any": [{"resources": {"kinds": ["Pod"], "names": ["db-*", "we?"]}}]}, _pod()) == "fail"
    both = {"all": [{"resources": {"kinds": ["Pod"]}}, {"resources": {"kinds": ["Pod"], "name": "db"}}]}
    assert _looks(both, _pod()) == "not matched"
    assert (
        _looks({"all": [{"resources": {"kinds": ["Pod"]}}, {"resources": {"kinds": ["Pod"], "name": "w*"}}]}, _pod())
        == "fail"
    )
    labelled = {"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": {"app": "w*"}}}}]}
    assert _looks(labelled, _pod(labels={"app": "web"})) == "fail"
    assert _looks(labelled, _pod()) == "not matched"
    noted = {"any": [{"resources": {"kinds": ["Pod"], "annotations": {"own*": "?*"}}}]}
    assert _looks(noted, _pod(annotations={"owner": "x"})) == "fail"
    assert _looks(noted, _pod(annotations={"owner": ""})) == "not matched"
    assert _looks({"any": [{"resources": {"kinds": ["Pod"], "operations": ["DELETE"]}}]}, _pod()) == "not matched"
    assert _looks({"resources": {"kinds": ["v1/Pod"]}}, _pod()) == "fail"  # the match written at the top
    assert _looks(pods, _pod(), {"any": [{"resources": {"namespaces": ["shop"]}}]}) == "not matched"
    assert (
        _looks(pods, _pod(), {"all": [{"resources": {"namespaces": ["shop"]}}, {"resources": {"name": "db"}}]})
        == "fail"
    )


def test_a_namespace_selector_reads_the_namespace_and_says_when_it_has_none() -> None:
    chosen = {"any": [{"resources": {"kinds": ["Pod"], "namespaceSelector": {"matchLabels": {"team": "a"}}}}]}
    assert _looks(chosen, _pod(), namespace=SHOP) == "fail"
    assert _looks(chosen, _pod(), namespace={**SHOP, "metadata": {"name": "shop"}}) == "not matched"
    assert _looks(chosen, _pod()) == "undetermined"


def test_who_asks_is_not_guessed() -> None:
    by = {"any": [{"resources": {"kinds": ["Pod"]}, "subjects": [{"kind": "User", "name": "dev-*"}]}]}
    assert _looks(by, _pod()) == "undetermined"
    assert _looks(by, _pod(), user={"username": "dev-ann"}) == "fail"
    assert _looks(by, _pod(), user={"username": "ops"}) == "not matched"
    groups = {"any": [{"resources": {"kinds": ["Pod"]}, "subjects": [{"kind": "Group", "name": "system:nodes"}]}]}
    assert _looks(groups, _pod(), user={"username": "n", "groups": ["system:nodes"]}) == "fail"


def test_a_policy_of_a_namespace_is_bound_to_it() -> None:
    rule = _rule({"pattern": {"metadata": {"name": "x"}}}, {"any": [{"resources": {"kinds": ["ConfigMap"]}}]})
    c = _one(_policy(rule, kind="Policy", metadata={"namespace": "shop"}))
    assert c.name == "shop.p.r"
    selector = c.objects[1]["spec"]["matchResources"]["namespaceSelector"]
    assert selector == {"matchLabels": {"kubernetes.io/metadata.name": "shop"}}


def test_a_kind_that_is_not_kubernetes_own_is_shown_every_resource_of_its_group_unless_its_plural_is_named() -> None:
    policy = _policy(_rule({"pattern": {"spec": {"a": 1}}}, {"any": [{"resources": {"kinds": ["x.io/v1/Widget"]}}]}))
    c = _one(policy)
    assert c.objects[0]["spec"]["matchConstraints"]["resourceRules"][0]["resources"] == ["*"]
    assert any("not a kind of Kubernetes itself" in n for n in c.notes)
    named = kc.compile_policy(policy, plurals={"Widget": "widgets"})[0]
    assert named.objects[0]["spec"]["matchConstraints"]["resourceRules"][0]["resources"] == ["widgets"]


# -- the rules Kyverno writes for the controllers of pods --------------------------------------------------------------

NO_LATEST = _rule(
    {"pattern": {"spec": {"containers": [{"image": "!*:latest"}]}}}, {"any": [{"resources": {"kinds": ["Pod"]}}]}
)


def _owner(kind: str, image: str) -> Obj:
    template = {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [{"name": "c", "image": image}]}}
    spec: Obj = {"template": template}
    version = "apps/v1"
    if kind == "CronJob":
        spec, version = {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": template}}}, "batch/v1"
    return {"apiVersion": version, "kind": kind, "metadata": {"name": "web", "namespace": "shop"}, "spec": spec}


def test_a_rule_for_pods_is_written_again_for_their_controllers() -> None:
    made = {c.rule: c for c in kc.compile_policy(_policy(NO_LATEST))}
    assert list(made) == ["r", "autogen-r", "autogen-cronjob-r"]
    assert kc.status(made["autogen-r"], vap.Request(_owner("Deployment", "nginx:latest")))[0] == "fail"
    assert kc.status(made["autogen-r"], vap.Request(_owner("Deployment", "nginx:1.27")))[0] == "pass"
    assert kc.status(made["autogen-cronjob-r"], vap.Request(_owner("CronJob", "nginx:latest")))[0] == "fail"
    assert kc.status(made["r"], vap.Request(_owner("Deployment", "nginx:latest")))[0] == "not matched"
    assert kc.status(made["autogen-r"], vap.Request(_owner("CronJob", "nginx:latest")))[0] == "not matched"


def test_the_annotation_and_a_match_by_name_or_label_stop_that() -> None:
    assert len(kc.compile_policy(_policy(NO_LATEST, metadata={"annotations": {AUTOGEN: "none"}}))) == 1
    only = kc.compile_policy(_policy(NO_LATEST, metadata={"annotations": {AUTOGEN: "Deployment,CronJob"}}))
    kinds = only[1].objects[0]["spec"]["matchConditions"][0]["expression"]
    assert "Deployment" in kinds and "StatefulSet" not in kinds and len(only) == 3
    by_label = _rule(
        NO_LATEST["validate"], {"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": {"a": "b"}}}}]}
    )
    assert len(kc.compile_policy(_policy(by_label))) == 1


def test_a_cel_rule_for_pods_has_its_paths_rewritten_as_kyverno_rewrites_them() -> None:
    no_latest = "object.spec.containers.all(c, !c.image.endsWith(':latest'))"
    rule = _rule({"cel": {"expressions": [{"expression": no_latest}]}},
                 {"any": [{"resources": {"kinds": ["Pod"], "operations": ["CREATE", "UPDATE"]}}]})  # fmt: skip
    made = {c.rule: c for c in kc.compile_policy(_policy(rule))}
    text = made["autogen-cronjob-r"].objects[0]["spec"]["validations"][0]["expression"]
    assert text.startswith("object.spec.jobTemplate.spec.template.spec.containers.all(")
    assert kc.status(made["autogen-r"], vap.Request(_owner("Deployment", "nginx:latest")))[0] == "fail"
    assert kc.status(made["r"], vap.Request(_pod()))[0] == "pass"


# -- an update of an object that was already wrong ---------------------------------------------------------------------


def test_an_update_of_an_object_that_already_failed_is_let_through_as_kyverno_lets_it() -> None:
    bad = {"containers": [{"name": "c", "image": "nginx:latest"}]}
    good = {"containers": [{"name": "c", "image": "nginx:1.27"}]}
    c = kc.compile_policy(_policy(NO_LATEST))[0]

    def update(new: Obj, old: Obj, rule: kc.Compiled = c) -> str:
        return vap.decide(
            rule.objects[0], rule.objects[1:2], vap.Request(_pod(new), old=_pod(old), operation="UPDATE")
        ).outcome

    assert vap.decide(c.objects[0], c.objects[1:2], vap.Request(_pod(bad))).outcome == "denied"
    assert update(bad, bad) == "allowed"  # it was wrong before: not this update's doing
    assert update(bad, good) == "denied"
    assert update(good, bad) == "allowed"
    strict = dict(NO_LATEST, validate={**NO_LATEST["validate"], "allowExistingViolations": False})
    assert update(bad, bad, kc.compile_policy(_policy(strict))[0]) == "denied"
    audit = kc.compile_policy(_policy(NO_LATEST, action="Audit"))[0]
    assert update(bad, good, audit) == "audited"


def test_a_pattern_is_not_held_to_an_object_that_is_deleted() -> None:
    c = kc.compile_policy(_policy(NO_LATEST))[0]
    gone = vap.Request(None, old=_pod({"containers": [{"name": "c", "image": "x:latest"}]}), operation="DELETE")
    assert vap.decide(c.objects[0], c.objects[1:2], gone).outcome == "not-matched"


# -- what is not compiled, and why -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "reason"),
    [
        (
            _rule(
                {"deny": {"conditions": {"any": [{"key": "{{ time_now_utc() }}", "operator": "Equals", "value": "a"}]}}}
            ),
            "deny conditions with the function time_now_utc",
        ),
        (
            _rule(
                {"deny": {"conditions": {"any": [{"key": "{{ request.object.a }}", "operator": "Sounds", "value": 1}]}}}
            ),
            "the operator Sounds",
        ),
        (
            _rule({"foreach": [{"list": "request.object.spec.containers"}]}),
            "a foreach that holds its elements to nothing",
        ),
        (_rule({"manifests": {"attestors": [{}]}}), "a check of signed manifests"),
        (_rule({"podSecurity": {"level": "baseline"}, "deny": {}}), "deny and podSecurity in one rule"),
        (_rule({"pattern": {"{{ request.object.metadata.name }}": "a"}}), "a variable in a key"),
        (_rule({"pattern": {"a": [["x"]]}}), "list inside a list"),
        (_rule({"pattern": {"metadata": {"labels": {"app*": "?*", "b*": "x"}}}}), "wildcards in more than one key"),
        (
            _rule({"pattern": {"a": "x"}}, preconditions={"all": []}) | {"preconditions": {"all": [{"key": 1}]}},
            "preconditions",
        ),
        (
            _rule({"pattern": {"a": "{{ c }}"}}, context=[{"name": "c", "apiCall": {"urlPath": "/x"}}]),
            "a call of the API",
        ),
        (_rule({"pattern": {"a": "x"}}, {"any": [{"resources": {"kinds": ["Widget/scale"]}}]}), "name its plural"),
        (
            _rule({"pattern": {"a": "x"}}, {"any": [{"resources": {"kinds": ["Pod"]}, "clusterRoles": ["admin"]}]}),
            "roles",
        ),
        (_rule({"pattern": {"a": 2**60}}), "past what a float holds"),
        # Kyverno's own check of a policy refuses these two, so no cluster ever ran them (validate_pattern.go).
        (_rule({"pattern": {"spec": {"^(containers)": []}}}), "existence anchor"),
        (_rule({"pattern": {"a": "x"}, "deny": {}}), "pattern and deny in one rule"),
        (_rule({"pattern": {"spec": {"^(containers)": {"image": "x"}}}}), "existence anchor"),
    ],
)
def test_a_rule_that_is_not_compiled_says_why(rule: Obj, reason: str) -> None:
    # A rule about who asks is one of a policy that does not run in the background, or Kyverno does not take it.
    c = kc.compile_policy(_policy(rule, spec={"background": "clusterRoles" not in str(rule)}))[0]
    assert not c.objects and reason in c.refused, c.refused


#: What `kyverno apply` 1.19.2 said of each: "Policies Skipped", with its reason.
NOT_TAKEN = [
    ({"rules": [_rule({"pattern": {"a": "x"}}), _rule({"pattern": {"a": "y"}})]}, "two rules of one name"),
    ({"admission": False, "background": False}, "neither admission nor background"),
    ({"rules": [_rule({"pattern": {"a": "x"}}, celPreconditions=[{"name": "n", "expression": "true"}])]}, "without cel"),
    *(({"rules": [_rule({"deny": {"conditions": {"any": [{"key": f"{{{{ {name} }}}}", "operator": "Equals",
                                                         "value": "x"}]}}})]}, name)
      for name in ("nope", "nope || ''", "target.a", "request.userInfo.username", "request.roles", "serviceAccountName",
                   "request")),
    ({"rules": [_rule({"pattern": {"a": "x"}}, exclude={"any": [{"clusterRoles": ["admin"]}]})]}, "clusterRoles"),
]  # fmt: skip


@pytest.mark.parametrize(("spec", "reason"), NOT_TAKEN)
def test_a_policy_kyverno_skips_is_told_from_a_rule_that_is_only_not_compiled(spec: Obj, reason: str) -> None:
    c = kc.compile_policy(_policy(*spec.pop("rules", [_rule({"pattern": {"a": "x"}})]), spec=spec))[0]
    assert c.not_taken and reason in c.refused, c.refused


def test_what_kyverno_takes_is_not_called_not_taken() -> None:
    names = (
        "request.name || ''",
        "request.object.a",
        "@",
        "images",
        "request.foo",
        "to_string(request.object.a)",
        "c.x",
    )
    for name in names:
        deny = {"deny": {"conditions": {"any": [{"key": f"{{{{ {name} }}}}", "operator": "Equals", "value": "x"}]}}}
        rule = _rule(deny, context=[{"name": "c", "variable": {"value": {"x": 1}}}])
        assert not kc.compile_policy(_policy(rule))[0].not_taken, name
    for name in ("request.userInfo.username", "serviceAccountName", "request"):
        deny = {"deny": {"conditions": {"any": [{"key": f"{{{{ {name} }}}}", "operator": "Equals", "value": "x"}]}}}
        assert not kc.compile_policy(_policy(_rule(deny), spec={"background": False}))[0].not_taken, name


def test_the_other_rules_of_the_policy_are_still_compiled() -> None:
    made = kc.compile_policy(
        _policy(_rule({"manifests": {"attestors": [{}]}}, name="a"), _rule({"pattern": {"a": 1}}, name="b"))
    )
    assert [(c.rule, bool(c.objects)) for c in made] == [("a", False), ("b", True)]


def test_what_is_compiled_is_cel_the_reader_takes() -> None:
    for c in kc.compile_policy(
        _policy(NO_LATEST, _rule({"pattern": {"a": [{"(k)": "x", "=(v)": ">1 | <-1"}]}}, name="t"))
    ):
        spec = c.objects[0]["spec"]
        for text in [
            v["expression"] for v in spec["validations"] + spec["variables"] + spec.get("matchConditions", [])
        ]:
            cel.parse(text)


# -- the report, the tests of Kyverno, and the commands ----------------------------------------------------------------


def test_the_report_counts_what_was_compiled_and_what_was_not() -> None:
    rep = kc.report(
        [_policy(NO_LATEST, _rule({"manifests": {"attestors": [{}]}}, name="signed")), {"kind": "ConfigMap"}]
    )
    assert rep["summary"]["rules"] == 4 and rep["summary"]["compiled"] == 3 and rep["summary"]["otherDocuments"] == 1
    assert rep["summary"]["objects"] == 6 == len(rep["objects"])
    assert list(rep["summary"]["reasons"].values()) == [1]
    audit = kc.report([_policy(NO_LATEST)], action="audit")
    assert {o["spec"]["validationActions"][0] for o in audit["objects"] if o["kind"].endswith("Binding")} == {"Audit"}
    with pytest.raises(kc.Refused):
        kc.report([_policy(NO_LATEST), _policy(NO_LATEST)])
    skipping = kc.report([_policy(NO_LATEST)], exclude_namespaces=kc.KYVERNO_SKIPS)["objects"]
    c = kc.Compiled("p", "r", "r", "pattern", "Enforce", skipping[:2])
    bad = {"containers": [{"name": "c", "image": "nginx:latest"}]}
    named = {"name": "kube-system", "labels": {"kubernetes.io/metadata.name": "kube-system"}}
    system = {"apiVersion": "v1", "kind": "Namespace", "metadata": named}
    assert kc.status(c, vap.Request(_pod(bad, namespace="kube-system"), namespace=system))[0] == "not matched"
    assert kc.status(c, vap.Request(_pod(bad)))[0] == "fail"  # by its name alone a namespace can be told


TEST = {
    "policies": ["policy.yaml"], "resources": ["resources.yaml"],
    "results": [
        {"policy": "p", "rule": "r", "kind": "Pod", "resources": ["good"], "result": "pass"},
        {"policy": "p", "rule": "r", "kind": "Pod", "resources": ["bad"], "result": "fail"},
        {"policy": "p", "rule": "r", "kind": "Deployment", "resources": ["web"], "result": "fail"},
        {"policy": "p", "rule": "r", "kind": "Pod", "resources": ["bad"], "result": "pass"},
        {"policy": "p", "rule": "signed", "kind": "Pod", "resources": ["bad"], "result": "fail"},
        {"policy": "p", "rule": "r", "kind": "Pod", "resources": ["nowhere"], "result": "fail"},
    ],
}  # fmt: skip


def _test_files(tmp_path: Path) -> Path:
    policy = _policy(
        NO_LATEST,
        _rule({"manifests": {"attestors": [{}]}}, {"any": [{"resources": {"kinds": ["Pod"]}}]}, name="signed"),
    )
    good, bad = _pod(name="good"), _pod({"containers": [{"name": "c", "image": "nginx:latest"}]}, name="bad")
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    (tmp_path / "resources.yaml").write_text(
        yaml.safe_dump_all([good, bad, _owner("Deployment", "x:latest")]), encoding="utf-8"
    )
    (tmp_path / "kyverno-test.yaml").write_text(yaml.safe_dump(TEST), encoding="utf-8")
    return tmp_path


def test_a_kyverno_test_file_is_run_without_kyverno(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    here = _test_files(tmp_path)
    assert main(["--format", "json", "policy", "test", "-f", str(here)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["summary"] == {"ok": 3, "differs": 1, "not determined": 2}
    rows = out["tests"][0]["results"]
    assert [r["outcome"] for r in rows] == ["ok", "ok", "ok", "differs", "not determined", "not determined"]
    assert "signed manifests" in rows[4]["why"] and "0 objects" in rows[5]["why"]
    TEST_OK = {**TEST, "results": TEST["results"][:3]}
    (here / "kyverno-test.yaml").write_text(yaml.safe_dump(TEST_OK), encoding="utf-8")
    assert main(["policy", "test", "-f", str(here / "kyverno-test.yaml")]) == 0
    assert "3 expected results met, 0 differ, 0 not determined" in capsys.readouterr().out


def test_policy_compile_writes_the_policies_and_says_what_it_left(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    here = _test_files(tmp_path)
    out_file = tmp_path / "admission.yaml"
    assert main(["policy", "compile", "-f", str(here / "policy.yaml"), "-o", str(out_file)]) == 1  # one rule is left
    said = capsys.readouterr().out
    assert "3 of 4 validate rules compiled to 6 objects" in said and "not compiled (1): a check of signed" in said
    made = list(yaml.safe_load_all(out_file.read_text(encoding="utf-8")))
    assert [o["kind"] for o in made] == ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"] * 3
    assert main(["--format", "json", "policy", "compile", "-f", str(here / "policy.yaml"), "--action", "audit"]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["summary"]["compiled"] == 3 and len(body["objects"]) == 6
    assert main(["policy", "compile", "-f", str(here / "resources.yaml")]) == 2  # no policy among the files


def test_policy_admit_decides_manifests_and_the_pods_of_their_controllers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    here = _test_files(tmp_path)
    only_pods = _policy(NO_LATEST, metadata={"annotations": {AUTOGEN: "none"}})
    (here / "pods-only.yaml").write_text(yaml.safe_dump(only_pods), encoding="utf-8")
    assert (
        main(
            [
                "--format",
                "json",
                "policy",
                "admit",
                "-p",
                str(here / "pods-only.yaml"),
                "-f",
                str(here / "resources.yaml"),
            ]
        )
        == 1
    )
    rows = json.loads(capsys.readouterr().out)["objects"]
    said = {(r["kind"], r["name"], r.get("of", "")): r["outcome"] for r in rows}
    assert said == {
        ("Pod", "good", ""): "allowed", ("Pod", "bad", ""): "denied", ("Deployment", "web", ""): "not-matched",
        ("Pod", "web-", "the pod of Deployment/web"): "denied",  # the Deployment is taken, and its pods are not
    }  # fmt: skip
    assert (
        main(["policy", "admit", "-p", str(here / "pods-only.yaml"), "-f", str(here / "resources.yaml"), "--no-pods"])
        == 1
    )
    assert "the pod of" not in capsys.readouterr().out
    (here / "fine.yaml").write_text(yaml.safe_dump(_pod(name="good")), encoding="utf-8")
    assert main(["policy", "admit", "-p", str(here / "pods-only.yaml"), "-f", str(here / "fine.yaml")]) == 0


def test_a_key_is_read_as_go_reads_it() -> None:
    """Python's ``$`` also ends before a last line break, its ``\\d`` takes any script's digits and its ``strip()``
    takes off U+001C to U+001F. Go does none of the three, so neither may the reading of a pattern's keys and
    ranges: a key Kyverno takes for a plain field must not be compiled as an anchor."""
    assert kc._anchor("(image)") == ("()", "image")
    assert kc._anchor(" ^(containers)\u00a0") == ("^", "containers")
    assert kc._anchor("(image)\n") == ("()", "image")  # Go's TrimSpace takes the line break off first
    assert kc._anchor("\x1f(image)") == ("", "\x1f(image)")
    assert kc._operator("1-5") == "-" and kc._operator("\u0661-\u0665") == ""
    assert kc._operator("1-5\n") == ""
    assert kc.parse_kind("v1/Pod") == kc.parse_kind("v1/Pod") and kc._VERSION.match("v\u0661") is None


# -- found by an independent review, each reproduced against Kyverno or an API server ----------------------------------


def test_an_old_object_with_kyvernos_skip_words_does_not_let_an_update_through() -> None:
    """Kyverno tells a skip by the text of its error, and the error holds the value that failed. An old object whose
    value is ``conditional anchor mismatch`` therefore skipped the rule, to Kyverno: it did not fail it, and an
    update that fails is refused."""
    c = kc.compile_policy(_policy(_rule({"pattern": {"data": {"mode": "good"}}})))[0]
    new = _probe(data={"mode": "evil"})

    def update(old_mode: Any) -> str:
        old = _probe(data={"mode": old_mode})
        return vap.decide(c.objects[0], c.objects[1:2], vap.Request(new, old=old, operation="UPDATE")).outcome

    assert update("bad") == "allowed"  # an object that already failed: let through, as Kyverno lets it
    assert update("conditional anchor mismatch") == "denied"
    assert update("x global anchor mismatch x") == "denied"
    assert update(["a", {"b": "negation anchor matched in resource"}]) == "denied"
    assert update("good") == "denied"  # it did not fail before


def test_a_quantity_this_reader_does_not_hold_is_not_compared_as_a_text() -> None:
    c = kc.compile_policy(_policy(_rule({"pattern": {"data": {"limit": "!1e100001"}}})))[0]
    assert not c.objects and "exponent" in c.refused
    # Up to a hundred thousand digits it is a number, as it is to Kubernetes and so to Kyverno.
    big = _one(_policy(_rule({"pattern": {"a": "!1e4001"}})))
    assert kc.status(big, vap.Request(_probe(a="10e4000")))[0] == "fail"
    assert kc.status(big, vap.Request(_probe(a="1e4000")))[0] == "pass"
    assert kc.status(_one(_policy(_rule({"pattern": {"a": "<1"}}))), vap.Request(_probe(a="1E-4001")))[0] == "pass"


def test_a_cronjob_alone_among_the_controllers_still_gets_its_rule() -> None:
    policy = _policy(_rule({"pattern": {"spec": {"containers": [{"image": "!*:latest"}]}}}, _PODS, name="tag"))
    policy["metadata"]["annotations"] = {"pod-policies.kyverno.io/autogen-controllers": "CronJob"}
    assert [c.rule for c in kc.compile_policy(policy)] == ["tag", "autogen-cronjob-tag"]
    policy["metadata"]["annotations"] = {"pod-policies.kyverno.io/autogen-controllers": "Deployment"}
    assert [c.rule for c in kc.compile_policy(policy)] == ["tag", "autogen-tag"]


def test_what_the_policy_says_of_its_webhook_comes_before_what_it_says_of_itself() -> None:
    errs = _rule({"pattern": {"spec": {"^(containers)": [{"(stdin)": True}]}}})
    pod = _probe(spec={"containers": [{"name": "c"}]})

    def decided(**spec: Any) -> str:
        c = kc.compile_policy(_policy(errs, spec=spec))[0]
        return vap.decide(c.objects[0], c.objects[1:2], vap.Request(pod)).outcome

    assert decided() == "denied" and decided(failurePolicy="Ignore") == "allowed"
    assert decided(failurePolicy="Ignore", webhookConfiguration={"failurePolicy": "Fail"}) == "denied"
    assert decided(failurePolicy="Fail", webhookConfiguration={"failurePolicy": "Ignore"}) == "allowed"


def test_every_name_is_one_the_api_server_takes_and_no_two_rules_share_one() -> None:
    dns = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*\Z")
    for rule_name in ("[sec] no stdin", "one stdin?", "Check_Mode", "-x-", "..", "ünï", "a" * 300):
        errs = _rule(
            {"pattern": {"spec": {"^(containers)": [{"(stdin)": True}]}}, "failureAction": "Audit"}, name=rule_name
        )
        c = kc.compile_policy(_policy(errs))[0]
        names = [o["metadata"]["name"] for o in c.objects]
        assert len(names) == 2 and all(dns.match(n) and len(n) <= 253 for n in names), names
    first, second = (
        _policy(_rule({"pattern": {"a": "x"}}, name="c")),
        _policy(_rule({"pattern": {"a": "x"}}, name="b.c")),
    )
    first["metadata"]["name"], second["metadata"]["name"] = "a.b", "a"
    assert kc.compile_policy(first)[0].name != kc.compile_policy(second)[0].name


@pytest.mark.parametrize(
    ("rule", "policy_more", "why"),
    [
        (_rule({"pattern": {"metadata": {"name": "?*"}}}, {"any": [{"resources": {"kinds": ["*", "Job"]}}]}), {}, "*"),
        (
            _rule({"pattern": {"spec": {"a": "x"}}}, {"any": [{"resources": {"kinds": ["*"]}}]}),
            {"background": False},
            "looks past metadata",
        ),
        (
            _rule({"pattern": {"metadata": {"name": "?*"}}}, {"any": [{"resources": {"kinds": ["*"]}}]}),
            {},
            "runs in the background",
        ),
        (
            _rule(
                {"pattern": {"a": "x"}}, {"resources": {"kinds": ["Pod"]}}, exclude={"resources": {"kinds": ["Pod"]}}
            ),
            {},
            "takes away all",
        ),
        (
            _rule(
                {"pattern": {"a": "x"}},
                {
                    "any": [
                        {
                            "resources": {
                                "kinds": ["Pod"],
                                "selector": {"matchExpressions": [{"key": "skip-*", "operator": "DoesNotExist"}]},
                            }
                        }
                    ]
                },
            ),
            {},
            "Kubernetes does not take",
        ),
        (
            _rule(
                {"pattern": {"a": "x"}},
                {
                    "any": [
                        {
                            "resources": {
                                "kinds": ["Pod"],
                                "selector": {
                                    "matchExpressions": [
                                        {"key": "team", "operator": "NotIn", "values": ["Platform Team"]}
                                    ]
                                },
                            }
                        }
                    ]
                },
            ),
            {},
            "Kubernetes does not take",
        ),
        (
            _rule(
                {"pattern": {"a": "x"}},
                {"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": {"app*": "x", "app1": "y"}}}}]},
            ),
            {},
            "fits another of its labels",
        ),
        (_rule({"assert": {"object": {}}}), {}, "an assert"),
    ],
)
def test_what_kyverno_itself_does_not_take_is_not_compiled(rule: Obj, policy_more: Obj, why: str) -> None:
    c = kc.compile_policy(_policy(rule, spec=policy_more))[0]
    assert not c.objects and why in c.refused, c.refused


def test_a_policy_of_one_namespace_names_no_namespaces() -> None:
    policy = _policy(_rule({"pattern": {"a": "x"}}, {"any": [{"resources": {"kinds": ["Pod"], "namespaces": ["x"]}}]}))
    policy["kind"], policy["metadata"]["namespace"] = "Policy", "team-a"
    c = kc.compile_policy(policy)[0]
    assert not c.objects and "policy of one namespace" in c.refused


def test_a_long_pattern_on_a_very_long_text_is_past_where_kyverno_gives_up() -> None:
    """Kyverno's wildcard matcher stops after 2^27 steps and says no match. A regular expression does not stop."""
    pattern = "*" + "a" * 300 + "b"
    c = kc.compile_policy(_policy(_rule({"pattern": {"a": pattern}})))[0]
    assert kc.status(c, vap.Request(_probe(a="a" * 600 + "b")))[0] == "pass"
    word, why = kc.status(c, vap.Request(_probe(a="a" * 600_000 + "b")))
    assert word == "fail" and "cannot tell" in why
    assert "size(" not in json.dumps(kc.compile_policy(_policy(_rule({"pattern": {"a": "nginx:*"}})))[0].objects)


def test_the_old_object_is_matched_as_the_user_kyverno_makes_up_for_it() -> None:
    """An exclude on a subject whose wildcard fits Kyverno's made-up user leaves the old object out, so that it did
    not fail before, to Kyverno, and the update is refused."""
    by_user = {"any": [{"subjects": [{"kind": "User", "name": "kyverno:*"}]}]}
    rule = _rule({"pattern": {"a": "x"}}, exclude=by_user)
    alone = {"background": False}
    c = kc.compile_policy(_policy(rule, spec=alone))[0]
    update = vap.Request(_probe(a="y"), old=_probe(a="z"), operation="UPDATE", user={"username": "jo"})
    assert vap.decide(c.objects[0], c.objects[1:2], update).outcome == "denied"
    by_admin = {"any": [{"subjects": [{"kind": "User", "name": "admin"}]}]}
    other = kc.compile_policy(_policy(_rule({"pattern": {"a": "x"}}, exclude=by_admin), spec=alone))[0]
    assert vap.decide(other.objects[0], other.objects[1:2], update).outcome == "allowed"


def test_a_match_block_with_no_kind_is_one_kyverno_does_not_take() -> None:
    for match in (
        {"all": [{"resources": {"kinds": ["Pod"]}}, {"resources": {"name": "db"}}]},
        {"any": [{"resources": {}}, {"resources": {"kinds": ["Pod"]}}]},
        {"any": [{"resources": {"kinds": ["Pod"]}}], "resources": {"kinds": ["Pod"]}},
        {"resources": {"namespaces": ["shop"]}},
    ):
        c = kc.compile_policy(_policy(_rule({"pattern": {"metadata": {"name": "x"}}}, match)))[0]
        assert not c.objects and "Kyverno does not take" in c.refused, c.refused


def test_kyvernos_default_installation_is_never_asked_about_some_kinds() -> None:
    everything = _policy(_rule({"pattern": {"metadata": {"labels": {"team": "?*"}}}}, {"resources": {"kinds": ["*"]}}))
    everything["spec"]["background"] = False
    rep = kc.report([everything], exclude_namespaces=kc.KYVERNO_SKIPS, kyverno_kinds=True)
    policy, binding = rep["objects"][0], rep["objects"][1]
    left_out = policy["spec"]["matchConstraints"]["excludeResourceRules"]
    assert {"apiGroups": [""], "apiVersions": ["*"], "operations": ["*"],
            "resources": ["events", "nodes", "nodes/*", "bindings", "pods/binding"]} in left_out  # fmt: skip
    assert any(r["apiGroups"] == ["apps"] and "replicasets" in r["resources"] for r in left_out)
    event = {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "e", "namespace": "default"}}
    plain = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": "default"}}
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}
    assert vap.decide(policy, [binding], vap.Request(event, namespace=space)).outcome == "not-matched"
    assert vap.decide(policy, [binding], vap.Request(plain, namespace=space)).outcome == "denied"
    assert "excludeResourceRules" not in kc.report([everything])["objects"][0]["spec"]["matchConstraints"]


def test_a_wildcard_of_the_policys_own_is_walked_without_going_back_for_ever() -> None:
    assert kc._wildcard_matches("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", "a" * 3000) is False
    assert kc._wildcard_matches("w*-?", "web-1") and not kc._wildcard_matches("", "x") and kc._wildcard_matches("", "")
    with pytest.raises(kc.Refused, match="too long"):
        kc._wildcard_matches("*a?" * 2000, "a" * 5000)
    slow = _one(_policy(_rule({"pattern": {"a": "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b"}})))
    assert kc.status(slow, vap.Request(_probe(a="a" * 3000)))[0] == "fail"


def test_a_test_may_not_have_a_file_read_from_outside_its_root(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "tests" / "one").mkdir(parents=True)
    here = _test_files(tmp_path / "tests" / "one")
    (tmp_path / "secret.yaml").write_text("TOP SECRET\nline two: [unclosed\n", encoding="utf-8")
    spec = {**TEST, "policies": ["policy.yaml", "../../secret.yaml"], "results": TEST["results"][:1]}
    (here / "kyverno-test.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")
    assert main(["policy", "test", "-f", str(here)]) == 5
    said = capsys.readouterr().out
    assert "names a file outside" in said and "SECRET" not in said and "0 expected results met" in said
    for outside in ("/etc/hostname", "../../.."):
        (here / "kyverno-test.yaml").write_text(yaml.safe_dump({**spec, "policies": [outside]}), encoding="utf-8")
        assert main(["policy", "test", "-f", str(here)]) == 5
        assert "names a file outside" in capsys.readouterr().out
    # the library keeps a policy one directory above its test, and that is inside the directory that was named
    (here / "kyverno-test.yaml").write_text(
        yaml.safe_dump({**TEST, "policies": ["../one/policy.yaml"], "results": TEST["results"][:3]}), encoding="utf-8"
    )
    assert main(["policy", "test", "-f", str(tmp_path / "tests")]) == 0
    assert main(["policy", "test", "-f", str(here), "--root", str(here / "nowhere")]) == 5


def test_a_test_that_holds_nothing_to_a_rule_is_not_a_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    here = _test_files(tmp_path)
    for body in (yaml.safe_dump({**TEST, "results": []}), "just: a map\n", "- a\n", ""):
        (here / "kyverno-test.yaml").write_text(body, encoding="utf-8")
        assert main(["policy", "test", "-f", str(here)]) == 5
        assert "no expected result in it" in capsys.readouterr().out


def test_a_name_cannot_write_a_line_of_its_own(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = _policy(_rule({"pattern": {"data": {"mode": "good"}}}, {"any": [{"resources": {"kinds": ["ConfigMap"]}}]}))
    forged = {"apiVersion": "v1", "kind": "ConfigMap", "data": {"mode": "evil"},
              "metadata": {"name": "x\nallowed: ConfigMap/everything in default\nsummary: 0 denied",
                           "namespace": "default"}}  # fmt: skip
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    (tmp_path / "m.yaml").write_text(yaml.safe_dump(forged), encoding="utf-8")
    assert main(["policy", "admit", "-p", str(tmp_path / "p.yaml"), "-f", str(tmp_path / "m.yaml")]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("denied: ConfigMap/x allowed: ConfigMap/everything")
    assert not [ln for ln in lines if ln.startswith(("allowed:", "summary:"))]
    odd = _policy(_rule({"pattern": {"a": "x"}}, {"any": [{"resources": {"kinds": ["Pod"], "annotations": {"k": 1}}}]},
                        name="r1\n9 of 9 validate rules compiled"))  # fmt: skip
    (tmp_path / "odd.yaml").write_text(yaml.safe_dump(odd), encoding="utf-8")
    main(["policy", "compile", "-f", str(tmp_path / "odd.yaml"), "-o", str(tmp_path / "out.yaml")])
    said = capsys.readouterr()
    assert not [ln for ln in (said.out + said.err).splitlines() if ln.startswith("9 of 9")]


def test_a_new_object_with_the_words_kyverno_reads_its_errors_by_is_refused_on_purpose() -> None:
    # Kyverno 1.19.2's command line says "skip" of the first three: its error quotes the value, and it reads the error.
    plain = _one(_policy(_rule({"pattern": {"a": "x"}})))
    for value in ("conditional anchor mismatch", "a global anchor mismatch here", ["conditional", "anchor mismatch"],
                  {"anchor": 1}, [[[["deep"]]]]):  # fmt: skip
        word, why = kc.status(plain, vap.Request(_probe(a=value)))
        assert word == "fail" and "cannot tell" in why, (value, word, why)
    for value in ("y", "an anchor", ["a", "b"], {"k": "v"}, 7, None):
        word, why = kc.status(plain, vap.Request(_probe(a=value)))
        assert word == "fail" and "cannot tell" not in why, (value, word, why)
    assert kc.status(plain, vap.Request(_probe(a="x")))[0] == "pass"
    # Beneath a conditional anchor Kyverno gives the error its kind, and what it quotes is read by nobody.
    beneath = _one(_policy(_rule({"pattern": {"(a)": "x", "b": "yes!"}})))
    assert kc.status(beneath, vap.Request(_probe(a="conditional anchor mismatch", b="yes!")))[0] == "skip"
    # A value that passes is quoted nowhere.
    assert (
        kc.status(_one(_policy(_rule({"pattern": {"a": "*anchor*"}}))), vap.Request(_probe(a="anchor mismatch")))[0]
        == "pass"
    )


@pytest.mark.parametrize("name", [None, "", 1, False])
def test_a_policy_or_a_rule_whose_name_is_no_text_is_refused(name: Any) -> None:
    """`name: n` is false to Kyverno's reader, and its command line then runs none of the policy's rules."""
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]}}
    rule["validate"] = {"message": "m", "pattern": {"spec": {"hostname": "x"}}}
    for policy_name, rule_name in ((name, "r"), ("p", name)):
        policy = {
            "kind": "ClusterPolicy",
            "metadata": {"name": policy_name},
            "spec": {"rules": [{**rule, "name": rule_name}]},
        }
        got = kc.compile_policy(policy)
        assert got and all("Kyverno does not take it" in str(c.refused) and not c.objects for c in got)


@pytest.mark.parametrize(
    ("said", "validates", "others"),
    [
        ("Deployment,CronJob", ["Deployment", "CronJob"], ["Deployment", "CronJob"]),
        ("Deployment, CronJob", ["Deployment"], ["Deployment", "CronJob"]),
        ("none", [], []),
        ("", [], []),
        ("none,Job", ["Job"], ["Job"]),
        ("Rollout", ["Rollout"], ["Rollout"]),
        ("Rollout,Job", ["Job"], ["Job"]),
        ("all,Job", ["Job"], ["Job", "CronJob"]),
        ("CronJobs", ["CronJobs"], ["CronJobs", "CronJob"]),
        ("Deployment ", [], []),
    ],
)
def test_the_controllers_annotation_is_read_letter_by_letter_as_kyverno_reads_it(
    said: str, validates: list[str], others: list[str]
) -> None:
    """Held to Kyverno's command line by 21 spellings. A validate rule goes by the kind of the object at hand, and
    every other rule by the text of the annotation."""
    pods = {"any": [{"resources": {"kinds": ["Pod"]}}]}
    policy = _policy(_rule({"pattern": {"spec": {"hostname": "x"}}}, pods), metadata={"annotations": {AUTOGEN: said}})
    assert kc.autogen_controllers(policy, validate=True) == validates
    assert kc.autogen_controllers(policy) == others
    assert kc.autogen_controllers({**policy, "metadata": {"name": "p"}}) == list(kc.CONTROLLERS)


def test_the_annotation_all_is_one_kyverno_does_not_take_any_more() -> None:
    pods = {"any": [{"resources": {"kinds": ["Pod"]}}]}
    policy = _policy(_rule({"pattern": {"spec": {"hostname": "x"}}}, pods), metadata={"annotations": {AUTOGEN: "all"}})
    got = kc.compile_policy(policy)
    assert got and all("does not take any more" in c.refused for c in got)


def test_a_rule_that_also_mutates_or_asks_for_background_requests_is_refused() -> None:
    # These refusals once stood behind the return of another function, where nothing reached them.
    for more, why in (({"mutate": {"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}}}, "a mutate rule"),
                      ({"generate": {"kind": "ConfigMap"}}, "a generate rule"),
                      ({"verifyImages": [{"imageReferences": ["*"]}]}, "a verifyImages rule"),
                      ({"skipBackgroundRequests": False}, "skipBackgroundRequests: false")):  # fmt: skip
        c = kc.compile_policy(_policy(_rule({"pattern": {"a": "x"}}, **more)))[0]
        assert not c.objects and c.refused == why, c.refused


def test_a_policy_is_read_with_the_types_kyverno_reads(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Found by a review: written without quotes, 1e3, 0o17, +.5 and Y are a number or a truth value to the reader
    # Kyverno and kubectl use and a text to PyYAML, and 1:30 is the other way round. Kyverno's command line fails the
    # text "1e3" and passes "1000" against the pattern 1e3.
    head = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nspec:\n"
    head += "  validationFailureAction: Enforce\n  background: false\n  rules:\n  - name: r\n"
    head += "    match: {any: [{resources: {kinds: [ConfigMap]}}]}\n"
    for written, good, bad in (("1e3", "1000", "1e4"), ("0o17", "15", "0o17"), ("1:30", "1:30", "90"),
                               ('"1e3"', "1000", "1e4")):  # fmt: skip
        rule = f"    validate: {{message: 'no', pattern: {{data: {{a: {written}}}}}}}\n"
        (tmp_path / "p.yaml").write_text(head + rule)
        meta = [{"name": n, "namespace": "default"} for n in ("good", "bad")]
        maps = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": m, "data": {"a": v}}
                for m, v in zip(meta, (good, bad), strict=True)]  # fmt: skip
        (tmp_path / "m.yaml").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": maps}))
        assert main(["policy", "admit", "-p", str(tmp_path / "p.yaml"), "-f", str(tmp_path / "m.yaml")]) == 1
        said = capsys.readouterr().out
        assert "allowed: ConfigMap/good" in said and "denied: ConfigMap/bad" in said, (written, said)


def test_a_rule_that_is_named_as_kyverno_names_its_own_is_not_dropped_in_silence() -> None:
    # Kyverno's `ComputeRules` leaves it out for the kinds it writes rules for, and asks it of the others.
    def names(*rules: dict[str, Any]) -> dict[str, str]:
        policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
                  "spec": {"rules": list(rules)}}  # fmt: skip
        return {c.rule: c.refused for c in kc.compile_policy(policy)}

    def rule(name: str, kind: str) -> dict[str, Any]:
        return {"name": name, "match": {"any": [{"resources": {"kinds": [kind]}}]},
                "validate": {"pattern": {"metadata": {"labels": {"owner": "?*"}}}}}  # fmt: skip

    said = names(rule("image", "Pod"), rule("autogen-owner", "ConfigMap"))
    assert set(said) == {"image", "autogen-image", "autogen-cronjob-image", "autogen-owner"}
    assert "whose own name begins with autogen-" in said["autogen-owner"] and not said["autogen-image"]
    assert names(rule("autogen-owner", "ConfigMap")) == {"autogen-owner": ""}  # beside no rule of Kyverno's own


def test_a_policy_or_an_exception_with_a_key_twice_is_none(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nspec:\n  rules:\n  - name: r\n"
        "    match: {any: [{resources: {kinds: [Pod]}}]}\n    validate: {pattern: {metadata: {name: '?*'}}}\n",
        encoding="utf-8",
    )
    exception = tmp_path / "e.yaml"
    exception.write_text(
        "apiVersion: kyverno.io/v2\nkind: PolicyException\nmetadata: {name: e}\nspec:\n"
        "  exceptions: [{policyName: p, ruleNames: [r]}]\n"
        "  match: {any: [{resources: {kinds: [Pod], names: [only-this]}}]}\n"
        "  match: {any: [{resources: {kinds: [Pod]}}]}\n",
        encoding="utf-8",
    )
    assert main(["policy", "compile", "-f", str(policy), "--exception", str(exception)]) == 2
    assert "is there twice" in capsys.readouterr().err
    policy.write_text(policy.read_text(encoding="utf-8") + "spec: {rules: []}\n", encoding="utf-8")
    assert main(["policy", "compile", "-f", str(policy)]) == 2
