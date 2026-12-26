"""Kyverno's legacy mutate rules, compiled to MutatingAdmissionPolicies that leave the same object (G665).

The first test replays what the Kyverno 1.19.2 command line made of the objects of its own policy library and of
made-up policies (`tests/data/kyverno_cli_mutations.json`, written by `scripts/kyverno_mutate_parity.py --record`).
The rest holds the compiler to what Kyverno's and kustomize's sources say, each a thing that was found by asking
Kyverno: where a new element of a list goes, what a `+()` in an element of a list does to the elements after the
first, what Kyverno changes of an object in places the patch does not name.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cel, mutating, vap
from kube_noob import kyverno_mutate as km
from kube_noob.cli import main

Obj = dict[str, Any]
RECORD = json.loads((Path(__file__).parent / "data" / "kyverno_cli_mutations.json").read_text(encoding="utf-8"))


def _policy(*mutates: Obj, kinds: tuple[str, ...] = ("Pod",), autogen: str = "none", **more: Any) -> Obj:
    rules = [
        {"name": f"r{i}", "match": {"any": [{"resources": {"kinds": list(kinds)}}]}, "mutate": m, **more}
        for i, m in enumerate(mutates)
    ]
    meta = {"name": "p", "annotations": {"pod-policies.kyverno.io/autogen-controllers": autogen}}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": meta, "spec": {"rules": rules}}


def _pod(spec: Obj | None = None, **meta: Any) -> Obj:
    spec = spec if spec is not None else {"containers": [{"name": "a", "image": "nginx"}]}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "o", "namespace": "default", **meta}, "spec": spec}


def _left(policy: Obj, o: Obj, cli: bool = True) -> tuple[str, Any]:
    """What the compiled policy leaves of an object: its outcome, and the object or the reason."""
    made = km.compile_policy(policy, cli=cli)
    assert made.objects, [c.refused for c in made.rules]
    got = mutating.mutate(made.objects[0], made.objects[1:], vap.Request(o, user={"username": "", "groups": []}))
    return got.outcome, got.object if got.outcome in {"mutated", "unchanged"} else "; ".join(got.why)


def _psm(overlay: Obj, o: Obj, **more: Any) -> tuple[str, Any]:
    return _left(_policy({"patchStrategicMerge": overlay}, **more), o)


def _refused(mutate: Obj, **more: Any) -> str:
    made = km.compile_policy(_policy(mutate, **more))
    assert not made.objects
    return made.rules[0].refused


@pytest.mark.parametrize("cli", [True, False])  # as held to `kyverno apply`, and as `policy compile` ships it
def test_the_compiled_policy_leaves_the_object_kyverno_left(cli: bool) -> None:
    assert RECORD["kyverno"] == "1.19.2"
    compared = decided = changed = errors = 0
    for case in RECORD["cases"]:
        made = km.compile_policy(case["policy"], cli=cli)
        assert made.objects and not [c.refused for c in made.rules if c.refused], case["policy"]["metadata"]["name"]
        for o, theirs in case["answers"]:
            space = {"apiVersion": "v1", "kind": "Namespace",
                     "metadata": {"name": o["metadata"].get("namespace", ""), "labels": {}}}  # fmt: skip
            req = vap.Request(o, namespace=space, user={"username": "", "groups": []})
            got = mutating.mutate(made.objects[0], made.objects[1:], req)
            compared += 1
            why = "; ".join(got.why)
            if got.outcome == "refused" and "has an error here" in why:
                assert theirs == "error", (case["policy"], o)
                errors += 1
            elif got.outcome == "refused":
                assert "cannot tell" in why  # refused on purpose, where Kyverno gave an object: never the other way
                continue
            else:
                assert got.outcome in {"mutated", "unchanged"}, why
                assert theirs != "error" and mutating._same(got.object, theirs), (case["policy"], o, got.object)
                changed += got.outcome == "mutated"
            decided += 1
    # The replay is of no use if it replays nothing: what is counted is what was really held to Kyverno's answer.
    assert compared >= 140 and decided >= 0.8 * compared and changed >= 60 and errors >= 3, (
        compared, decided, changed, errors)  # fmt: skip


def test_a_rule_with_targets_changes_the_objects_kyverno_changed() -> None:
    compared = changed = 0
    for case in RECORD["existing"]:
        rules = km.compile_existing(case["policy"], cli=True)
        assert rules and not [e.refused for e in rules if e.refused]
        others = [o for o, _ in case["answers"]]
        rows = km.existing(rules, case["trigger"], others)
        left = {(r["kind"], r["namespace"], r["name"]): r for r in rows if "kind" in r}
        for o, theirs in case["answers"]:
            row = left.get((o["kind"], o["metadata"].get("namespace", ""), o["metadata"]["name"]))
            if row is not None and row["outcome"] in {"refused", "undetermined"}:
                continue  # Kyverno prints only what it changed, so its error and its leaving alone look the same
            compared += 1
            if theirs is None:
                assert row is None or row["outcome"] == "unchanged", (case["policy"], o)
            else:
                assert row is not None and row["outcome"] == "mutated" and mutating._same(row["left"], theirs), o
                changed += 1
    assert compared >= 15 and changed >= 10, (compared, changed)


def test_a_new_element_goes_to_the_front_and_a_named_one_moves_there() -> None:
    spec = {"containers": [{"name": "a", "image": "x"}, {"name": "b", "image": "y"}]}
    overlay = {"spec": {"containers": [{"name": "b", "imagePullPolicy": "Always"}, {"name": "new", "image": "z"}]}}
    outcome, left = _psm(overlay, _pod(spec))
    assert outcome == "mutated"
    assert left["spec"]["containers"] == [
        {"name": "b", "image": "y", "imagePullPolicy": "Always"}, {"name": "new", "image": "z"},
        {"name": "a", "image": "x"},
    ]  # fmt: skip


def test_a_list_of_a_kind_kustomize_has_no_schema_for_is_replaced_whole() -> None:
    thing = {"apiVersion": "example.com/v1", "kind": "Thing", "metadata": {"name": "o", "namespace": "default"},
             "spec": {"containers": [{"name": "a", "image": "x"}, {"name": "b"}]}}  # fmt: skip
    outcome, left = _psm({"spec": {"containers": [{"name": "b", "x": 1}]}}, thing, kinds=("Thing",))
    assert outcome == "mutated" and left["spec"]["containers"] == [{"name": "b", "x": 1}]
    # And so is a list of a Pod that is newer than the schema kustomize carries (Kubernetes 1.21).
    pod = _pod({"containers": [{"name": "a", "image": "x"}], "schedulingGates": [{"name": "one"}]})
    assert _psm({"spec": {"schedulingGates": [{"name": "two"}]}}, pod)[1]["spec"]["schedulingGates"] == [
        {"name": "two"}
    ]


def test_a_condition_on_an_element_picks_the_elements_and_moves_them_first() -> None:
    spec = {"containers": [{"name": "a", "image": "nginx"}, {"name": "b", "image": "busybox:latest"}]}
    overlay = {"spec": {"containers": [{"(image)": "*:latest", "imagePullPolicy": "Always"}]}}
    outcome, left = _psm(overlay, _pod(spec))
    assert outcome == "mutated"
    assert [c["name"] for c in left["spec"]["containers"]] == ["b", "a"]
    assert (
        left["spec"]["containers"][0]["imagePullPolicy"] == "Always"
        and "imagePullPolicy" not in left["spec"]["containers"][1]
    )
    assert _psm(overlay, _pod({"containers": [{"name": "a", "image": "nginx"}]}))[0] == "unchanged"


def test_the_first_element_decides_an_add_if_absent_for_all_that_follow() -> None:
    overlay = {"spec": {"containers": [{"(name)": "*", "securityContext": {"+(runAsNonRoot)": True}}]}}
    has = {"name": "a", "image": "i", "securityContext": {"runAsNonRoot": False}}
    lacks = {"name": "b", "image": "i"}
    # The first one has it, so Kyverno drops the key from its patch and the second gets nothing.
    assert _psm(overlay, _pod({"containers": [has, lacks]}))[0] == "unchanged"
    # The first one lacks it, so the key is set on each, over what the second one says.
    outcome, left = _psm(overlay, _pod({"containers": [lacks, {**has, "name": "c"}]}))
    assert outcome == "mutated"
    assert [c["securityContext"]["runAsNonRoot"] for c in left["spec"]["containers"]] == [True, True]


def test_a_global_anchor_ends_the_rule_where_no_element_meets_it() -> None:
    overlay = {"metadata": {"annotations": {"+(safe)": "true"}}, "spec": {"volumes": [{"<(emptyDir)": {}}]}}
    with_one = _pod({"containers": [], "volumes": [{"name": "v", "emptyDir": {}}]})
    assert _psm(overlay, with_one)[1]["metadata"]["annotations"] == {"safe": "true"}
    assert (
        _psm(overlay, _pod({"containers": [], "volumes": [{"name": "v", "hostPath": {"path": "/"}}]}))[0] == "unchanged"
    )
    assert _psm(overlay, _pod({"containers": []}))[0] == "unchanged"  # no list at all: the anchor is not met
    # A list of nothing has no element that fails the anchor, and Kyverno goes on.
    assert _psm(overlay, _pod({"containers": [], "volumes": []}))[0] == "mutated"


def test_an_empty_map_is_never_added_and_an_empty_list_is() -> None:
    assert _psm({"spec": {"nodeSelector": {}}}, _pod())[0] == "unchanged"
    left = _psm({"spec": {"volumes": [{"name": "v", "emptyDir": {}}], "tolerations": []}}, _pod())[1]
    assert left["spec"]["volumes"] == [{"name": "v"}] and left["spec"]["tolerations"] == []


def test_a_number_over_a_text_is_written_as_a_text() -> None:
    thing = {"apiVersion": "example.com/v1", "kind": "Thing", "metadata": {"name": "o", "namespace": "default"},
             "spec": {"a": "text", "b": 1}}  # fmt: skip
    left = _psm({"spec": {"a": 80, "b": 80, "c": True}}, thing, kinds=("Thing",))[1]
    assert left["spec"] == {"a": "80", "b": 80, "c": True}


def test_what_kyverno_would_change_in_places_the_patch_does_not_name_is_refused() -> None:
    # kustomize walks every list it merges by a key: two variables of one name become one, whatever the patch says.
    twice = {"name": "a", "image": "i", "env": [{"name": "X", "value": "1"}, {"name": "X", "value": "2"}]}
    outcome, why = _psm({"metadata": {"labels": {"l": "v"}}}, _pod({"containers": [twice]}))
    assert outcome == "refused" and "cannot tell" in why
    once = {"name": "a", "image": "i", "env": [{"name": "X", "value": "1"}, {"name": "Y", "value": "2"}]}
    assert _psm({"metadata": {"labels": {"l": "v"}}}, _pod({"containers": [once]}))[0] == "mutated"
    # Two ports of one number are two where their protocols differ, as a DNS server has them.
    dns = {
        "name": "a",
        "image": "i",
        "ports": [{"containerPort": 53, "protocol": "UDP"}, {"containerPort": 53, "protocol": "TCP"}],
    }
    assert _psm({"metadata": {"labels": {"l": "v"}}}, _pod({"containers": [dns]}))[0] == "mutated"
    # An object inside an object of an unknown kind is merged by its own kind's keys: that is not followed.
    inner = {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [{"name": "a"}, {"name": "a"}]}}
    thing = {"apiVersion": "example.com/v1", "kind": "Thing", "metadata": {"name": "o", "namespace": "default"},
             "spec": {"template": inner}}  # fmt: skip
    assert _psm({"metadata": {"labels": {"l": "v"}}}, thing, kinds=("Thing",))[0] == "refused"


def test_a_value_of_the_wrong_shape_is_kyvernos_error_and_refuses() -> None:
    outcome, why = _psm({"metadata": {"labels": {"a": "b"}}}, _pod(labels="text"))
    assert outcome == "refused" and "has an error here" in why
    outcome, why = _psm({"spec": {"containers": [{"name": "a", "image": "x"}]}}, _pod({"containers": "text"}))
    assert outcome == "refused" and "has an error here" in why


def test_rules_of_one_policy_are_mutations_of_one_policy_in_their_order() -> None:
    first = {"patchStrategicMerge": {"metadata": {"labels": {"step": "one"}}}}
    second = {"patchStrategicMerge": {"metadata": {"labels": {"(step)": "one", "seen": "yes"}}}}
    made = km.compile_policy(_policy(first, second))
    assert [o["kind"] for o in made.objects] == ["MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"]
    assert len(made.objects[0]["spec"]["mutations"]) == 2
    assert _left(_policy(first, second), _pod())[1]["metadata"]["labels"] == {"step": "one", "seen": "yes"}
    assert _left(_policy(second, first), _pod())[1]["metadata"]["labels"] == {"step": "one"}


def test_a_rule_after_one_that_is_not_compiled_is_not_compiled_either() -> None:
    lookup = {"patchStrategicMerge": {"metadata": {"labels": {"a": "$(./../b)"}}}}
    plain = {"patchStrategicMerge": {"metadata": {"labels": {"b": "c"}}}}
    made = km.compile_policy(_policy(plain, lookup, plain))
    assert [bool(c.expressions) for c in made.rules] == [True, False, False]
    assert "reference" in made.rules[1].refused and "comes after the rule r1" in made.rules[2].refused
    assert len(made.objects[0]["spec"]["mutations"]) == 1


@pytest.mark.parametrize(
    ("mutate", "word"),
    [
        (
            {"targets": [{"apiVersion": "v1", "kind": "ConfigMap"}], "patchStrategicMerge": {"data": {"a": "b"}}},
            "targets",
        ),
        ({"patchStrategicMerge": {"metadata": {"labels": {"a": None}}}}, "null"),
        (
            {"patchStrategicMerge": {"spec": {"containers": [{"(name)": "a", "x": 1}, {"(name)": "b", "x": 2}]}}},
            "two elements",
        ),
        ({"patchStrategicMerge": {"metadata": {"labels": {"a": 1}}}}, "no text"),
        ({"patchStrategicMerge": {"spec": {"=(a)": "b"}}}, "validate rules"),
        ({"patchStrategicMerge": {"spec": {"$patch": "delete"}}}, "directive"),
        ({"patchStrategicMerge": {"spec": {"+(a)": {"(b)": "c", "d": "e"}}}}, "under a +()"),
        ({"patchesJson6902": "- op: test\n  path: /a\n  value: 1\n"}, "test"),
        ({"patchesJson6902": "- op: add\n  path: /spec/a/-1\n  value: 1\n"}, "counted from the end"),
        ({"foreach": [{"list": "request.object.spec.containers", "patchStrategicMerge": {"a": "b"}}]}, "picked by"),
    ],
)
def test_what_is_not_followed_is_refused_with_its_name(mutate: Obj, word: str) -> None:
    assert word in _refused(mutate)


def _label(value: str) -> Obj:
    return {"patchStrategicMerge": {"metadata": {"labels": {"a": value}}}}


def test_an_entry_of_a_context_is_worked_out_and_a_lookup_no_admission_policy_can_make_is_refused() -> None:
    one = [{"name": "one", "variable": {"jmesPath": "request.object.spec.v", "default": "d"}}]
    assert _left(_policy(_label("{{ one }}"), context=one), _pod({"v": "x"}))[1]["metadata"]["labels"] == {"a": "x"}
    assert _left(_policy(_label("p-{{ one }}"), context=one), _pod({}))[1]["metadata"]["labels"] == {"a": "p-d"}
    del one[0]["variable"]["default"]
    assert "has an error here" in _left(_policy(_label("{{ one }}"), context=one), _pod({}))[1]
    for entry in ({"apiCall": {"urlPath": "/version"}}, {"imageRegistry": {"reference": "x"}}):
        assert "while the request waits" in _refused(_label("{{ c }}"), context=[{"name": "c", **entry}])
    # One that nothing asks for is never loaded.
    unread = _policy(_label("b"), context=[{"name": "c", "apiCall": {"urlPath": "/version"}}])
    assert _left(unread, _pod({}))[1]["metadata"]["labels"] == {"a": "b"}


def test_a_configmap_is_the_parameter_of_the_policy_or_is_written_into_it() -> None:
    context = [{"name": "c", "configMap": {"name": "x", "namespace": "shop"}}]
    policy = _policy(_label("{{ c.data.team }}"), context=context)
    held = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x", "namespace": "shop"},
            "data": {"team": "blue"}}  # fmt: skip
    made = km.compile_policy(policy)
    mutating_policy, binding = made.objects
    assert mutating_policy["spec"]["paramKind"] == {"apiVersion": "v1", "kind": "ConfigMap"}
    assert binding["spec"]["paramRef"] == {"name": "x", "namespace": "shop", "parameterNotFoundAction": "Deny"}
    asked = vap.Request(_pod({}), user={"username": "", "groups": []})
    assert mutating.mutate(mutating_policy, [binding], asked, [held]).object["metadata"]["labels"] == {"a": "blue"}
    assert mutating.mutate(mutating_policy, [binding], asked, []).outcome == "undetermined"
    kept = km.report([policy])["objects"][2:]
    assert [o["kind"] for o in kept] == ["MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"]
    assert mutating.mutate(kept[0], kept[1:], asked, [held]).outcome == "not-matched"
    written = km.compile_policy(policy, config_maps={("shop", "x"): held})
    assert "paramKind" not in written.objects[0]["spec"]
    assert mutating.mutate(written.objects[0], written.objects[1:], asked).object["metadata"]["labels"] == {"a": "blue"}
    other = [{"name": "c", "configMap": {"name": "y"}}]
    two = _policy(_label("{{ c.data.team }}"), context=context)
    two["spec"]["rules"].append({**two["spec"]["rules"][0], "name": "r9", "context": other})
    assert "a second ConfigMap" in km.compile_policy(two).rules[1].refused


def test_kyverno_writes_the_rule_again_for_the_controllers_of_pods() -> None:
    policy = _policy({"patchStrategicMerge": {"spec": {"containers": [{"(name)": "*", "imagePullPolicy": "Always"}]}}},
                     autogen="Deployment,CronJob")  # fmt: skip
    made = km.compile_policy(policy)
    assert [(c.rule, c.source) for c in made.rules] == [
        ("r0", "r0"),
        ("autogen-r0", "r0"),
        ("autogen-cronjob-r0", "r0"),
    ]
    pod_spec = {"containers": [{"name": "a", "image": "i"}]}
    deployment = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d", "namespace": "default"},
                  "spec": {"template": {"spec": pod_spec}}}  # fmt: skip
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "c", "namespace": "default"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": pod_spec}}}}}  # fmt: skip
    assert _left(policy, deployment)[1]["spec"]["template"]["spec"]["containers"][0]["imagePullPolicy"] == "Always"
    left = _left(policy, cron)[1]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
    assert left["imagePullPolicy"] == "Always"
    resources = {r for rule in made.objects[0]["spec"]["matchConstraints"]["resourceRules"] for r in rule["resources"]}
    assert {"pods", "deployments", "cronjobs"} <= resources


def test_preconditions_decide_whether_the_patch_is_made_at_all() -> None:
    pre = {"all": [{"key": "{{ request.object.metadata.name }}", "operator": "Equals", "value": "o"}]}
    policy = _policy({"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}}, preconditions=pre)
    assert _left(policy, _pod())[0] == "mutated"
    other = _pod()
    other["metadata"]["name"] = "another"
    assert _left(policy, other)[0] == "unchanged"


# -- variables ---------------------------------------------------------------------------------------------------------


def _thing(spec: Obj, **meta: Any) -> Obj:
    return {"apiVersion": "example.com/v1", "kind": "Thing", "metadata": {"name": "o", "namespace": "default", **meta},
            "spec": spec}  # fmt: skip


def _out(overlay_value: Any, spec: Obj) -> tuple[str, Any]:
    outcome, left = _psm({"spec": {"out": overlay_value}}, _thing(spec), kinds=("Thing",))
    return outcome, left["spec"].get("out") if isinstance(left, dict) else left


def test_a_leaf_that_is_one_variable_takes_its_value_and_a_text_gets_it_written() -> None:
    whole, inside = "{{ request.object.spec.v }}", "pre-{{ request.object.spec.v }}-{{request.object.metadata.name}}"
    assert _out(whole, {"v": "text"}) == ("mutated", "text")
    assert _out(whole, {"v": 3}) == ("mutated", 3)
    assert _out(whole, {"v": True}) == ("mutated", True)
    assert _out(inside, {"v": "text"}) == ("mutated", "pre-text-o")
    assert _out(inside, {"v": 2000000}) == ("mutated", "pre-2000000-o")  # in digits, as JSON has a number
    assert _out(inside, {"v": 1.5}) == ("mutated", "pre-1.5-o")
    assert _out(inside, {"v": False}) == ("mutated", "pre-false-o")
    assert _out(inside, {"v": None}) == ("mutated", "pre-null-o")
    # A map, a list or a null as the whole value changes what the patch is, and a map in a text is JSON as Go
    # writes it: neither is followed, and the request is refused with the reason.
    for value in ({"a": 1}, [1], None):
        outcome, why = _out(whole, {"v": value})
        assert outcome == "refused" and "cannot tell" in why
    assert _out(inside, {"v": {"a": 1}})[0] == "refused"


def test_a_variable_that_names_nothing_is_the_rules_error_wherever_it_stands() -> None:
    outcome, why = _out("{{ request.object.spec.v }}", {})
    assert outcome == "refused" and "has an error here" in why
    # Kyverno puts every value in before it reads an anchor: the condition that would end the rule comes too late.
    overlay = {"spec": {"(never)": "there", "out": "{{ request.object.spec.v }}"}}
    outcome, why = _psm(overlay, _thing({}), kinds=("Thing",))
    assert outcome == "refused" and "has an error here" in why
    assert _psm(overlay, _thing({"v": 1}), kinds=("Thing",))[0] == "unchanged"
    # And so does the element of a list that its own anchor takes out of the patch before the patch is made.
    overlay = {"spec": {"containers": [{"name": "a"}, {"<(never)": {}, "name": "v-{{ request.object.spec.v }}"}]}}
    outcome, why = _psm(overlay, _thing({"containers": []}), kinds=("Thing",))
    assert outcome == "refused" and "has an error here" in why


def test_a_condition_that_is_a_variable_is_followed_where_it_comes_to_a_plain_word() -> None:
    overlay = {"spec": {"(v)": "{{ request.object.metadata.labels.w }}", "out": "hit"}}

    def held(v: Any, w: str) -> str:
        return _psm(overlay, _thing({"v": v}, labels={"w": w}), kinds=("Thing",))[0]

    assert held("x", "x") == "mutated" and held("x", "y") == "unchanged" and held(True, "true") == "mutated"
    # With a wildcard, an operator or a number in it Kyverno reads the text as a pattern: `>3` is met by 5.
    assert held("xyz", "x*") == "refused" and held("5", ">3") == "refused" and held("1.0", "1") == "refused"


def test_a_variable_in_a_json_patch_is_followed_between_quotes() -> None:
    quoted = '- op: add\n  path: /spec/out\n  value: "x-{{ request.object.spec.v }}"\n'

    def left(text: str, spec: Obj) -> tuple[str, Any]:
        outcome, got = _left(_policy({"patchesJson6902": text}, kinds=("Thing",)), _thing(spec))
        return outcome, got["spec"].get("out") if isinstance(got, dict) else got

    assert left(quoted, {"v": "a b"}) == ("mutated", "x-a b")
    assert left(quoted, {"v": 3}) == ("mutated", "x-3")
    assert left('- op: add\n  path: /spec/out\n  value: "{{ request.object.spec.v }}"\n', {"v": 3}) == ("mutated", "3")
    # Kyverno reads the text as YAML after the value is in: a quote in the value ends the text there.
    outcome, why = left(quoted, {"v": 'a"b'})
    assert outcome == "refused" and "cannot tell" in why
    assert "has an error here" in left(quoted, {})[1]
    assert "outside quotes" in _refused(
        {"patchesJson6902": "- op: add\n  path: /spec/out\n  value: a-{{ request.object.spec.v }}\n"}
    )
    # Alone it is followed where YAML can read it as nothing but a text: a name with a dot in it.
    bare = _policy({"patchesJson6902": "- op: add\n  path: /spec/out\n  value: {{ request.object.spec.v }}\n"})
    assert _left(bare, _pod({"v": "a.example.com"}))[1]["spec"]["out"] == "a.example.com"
    assert [_left(bare, _pod({"v": v}))[0] for v in ("yes", "1.5", "*.a.b", "a: b", "a.b #c")] == ["refused"] * 5
    assert "not the index of a foreach" in _refused(
        {"patchesJson6902": "- op: add\n  path: /spec/{{ request.object.spec.v }}\n  value: 1\n"}
    )


def test_operations_that_cannot_meet_are_one_patch_and_others_are_made_in_turn() -> None:
    apart = [
        {"op": "add", "path": "/spec/a/x", "value": 1},
        {"op": "add", "path": "/spec/b/-", "value": "{{ request.object.metadata.name }}"},
    ]
    # The rule asks about what the operations change: asked again before the second, the answer could be another.
    pre = {"all": [{"key": "{{ request.object.spec.a.x || 'none' }}", "operator": "Equals", "value": "none"}]}
    policy = _policy({"patchesJson6902": json.dumps(apart)}, kinds=("Free",), preconditions=pre)
    assert len(km.compile_policy(policy).objects[0]["spec"]["mutations"]) == 1
    assert _left(policy, _free({"a": {}, "b": ["z"]}))[1]["spec"] == {"a": {"x": 1}, "b": ["z", "o"]}
    # The map they part ways in has to be there: where the first would make it, the second finds it made.
    outcome, why = _left(policy, _free({"a": {}}))
    assert outcome == "mutated" and _left(policy, _free({}))[0] == "mutated"
    del why
    shared = [{"op": "add", "path": "/spec/n/a", "value": 1}, {"op": "add", "path": "/spec/n/b", "value": 2}]
    about = {"all": [{"key": "{{ request.object.spec.n.a || 'none' }}", "operator": "Equals", "value": "none"}]}
    policy = _policy({"patchesJson6902": json.dumps(shared)}, kinds=("Free",), preconditions=about)
    assert _left(policy, _free({"n": {}}))[1]["spec"] == {"n": {"a": 1, "b": 2}}
    assert _left(policy, _free({}))[0] == "refused"
    # Where the rule asks about something else, each is a mutation of its own, and nothing has to be there.
    name = {"all": [{"key": "{{ request.object.metadata.name }}", "operator": "Equals", "value": "o"}]}
    policy = _policy({"patchesJson6902": json.dumps(shared)}, kinds=("Free",), preconditions=name)
    assert len(km.compile_policy(policy).objects[0]["spec"]["mutations"]) == 2
    assert _left(policy, _free({}))[1]["spec"] == {"n": {"a": 1, "b": 2}}


# -- foreach -----------------------------------------------------------------------------------------------------------

_CONTAINERS = [{"name": "x", "image": "ix"}, {"name": "y", "image": "iy"}, {"name": "z", "image": "iz"}]


def _each(loop: Obj, spec: Obj, kind: str = "Thing") -> tuple[str, Any]:
    o = _pod(spec) if kind == "Pod" else _thing(spec)
    outcome, left = _left(_policy({"foreach": [{"list": "request.object.spec.containers", **loop}]}, kinds=(kind,)), o)
    return outcome, left["spec"] if isinstance(left, dict) else left


def test_a_foreach_patches_each_element_under_its_own_index() -> None:
    loop = {
        "patchesJson6902": "- op: add\n  path: /spec/containers/{{elementIndex}}/tag\n"
        '  value: "{{ element.image }}:{{ elementIndex }}"\n'
    }
    outcome, spec = _each(loop, {"containers": _CONTAINERS})
    assert outcome == "mutated" and [c["tag"] for c in spec["containers"]] == ["ix:0", "iy:1", "iz:2"]
    assert _each(loop, {"containers": []})[0] == "unchanged" and _each(loop, {"containers": None})[0] == "unchanged"
    # A list that is not there is an error of the rule, and so is an element without the field a variable names.
    assert "has an error here" in _each(loop, {})[1]
    assert "has an error here" in _each(loop, {"containers": [{"name": "x"}]})[1]
    # A null among the elements is passed over, and keeps its place in the count.
    spec = _each(loop, {"containers": [_CONTAINERS[0], None, _CONTAINERS[2]]})[1]
    assert spec["containers"][2]["tag"] == "iz:2" and spec["containers"][1] is None


def test_a_foreach_that_removes_its_elements_is_followed_from_the_last_to_the_first() -> None:
    remove = "- op: remove\n  path: /spec/containers/{{elementIndex}}\n"
    assert "Descending" in _refused(
        {"foreach": [{"list": "request.object.spec.containers", "patchesJson6902": remove}]}
    )
    pre = {"all": [{"key": "{{ element.name }}", "operator": "NotEquals", "value": "y"}]}
    loop = {"order": "Descending", "preconditions": pre, "patchesJson6902": remove}
    assert _each(loop, {"containers": _CONTAINERS}) == ("mutated", {"containers": [_CONTAINERS[1]]})


def test_a_foreach_is_refused_where_two_elements_would_change_one_place() -> None:
    same_place = '- op: add\n  path: /spec/log/-\n  value: "{{ element.name }}"\n'
    assert "does not go through" in _refused(
        {"foreach": [{"list": "request.object.spec.containers", "patchesJson6902": same_place}]}
    )
    whole = {"spec": {"last": "{{ element.name }}"}}
    assert "picked by" in _refused(
        {"foreach": [{"list": "request.object.spec.containers", "patchStrategicMerge": whole}]}
    )
    context = {"list": "request.object.spec.containers", "context": [{"name": "c", "configMap": {"name": "x"}}],
               "patchStrategicMerge": whole}  # fmt: skip
    assert "in the context of a foreach" in _refused({"foreach": [context]})


_IMAGE = "{{ regex_replace_all('^(localhost/|(?:[a-z0-9]+\\.)+[a-z0-9]+/)?(.*)$', '{{element.image}}', 'my.reg/$2' )}}"


@pytest.mark.parametrize("key", ["name", "(name)"])
def test_the_registry_of_every_image_is_replaced_as_the_library_does_it(key: str) -> None:
    patch = {"spec": {"containers": [{key: "{{ element.name }}", "image": _IMAGE}]}}
    policy = _policy({"foreach": [{"list": "request.object.spec.containers", "patchStrategicMerge": patch}]})
    images = {"nginx": "my.reg/nginx", "ghcr.io/a/b:2": "my.reg/a/b:2", "localhost/z": "my.reg/z",
              "localhost:5000/z": "my.reg/localhost:5000/z", "UP.io/x": "my.reg/UP.io/x"}  # fmt: skip
    for image, wanted in images.items():
        outcome, left = _left(policy, _pod({"containers": [{"name": "a", "image": image}]}))
        assert (outcome, left["spec"]["containers"][0]["image"]) == ("mutated", wanted)
    assert _left(policy, _pod({"containers": [{"name": "a", "image": "a\nb"}]}))[0] == "refused"
    beside = {"spec": {"containers": [{"name": "{{ element.name }}", "+(image)": "x"}]}}
    assert "whatever its name" in _refused(
        {"foreach": [{"list": "request.object.spec.containers", "patchStrategicMerge": beside}]}
    )


def test_what_stands_beside_the_element_of_a_foreach_is_merged_once() -> None:
    mount = {"name": "{{ element.name }}", "volumeMounts": [{"name": "certs", "mountPath": "/c"}]}
    patch = {"spec": {"containers": [mount], "volumes": [{"name": "certs", "configMap": {"name": "pem"}}]}}
    policy = _policy({"foreach": [{"list": "request.object.spec.containers", "patchStrategicMerge": patch}]})
    two = _pod({"containers": [{"name": "a"}, {"name": "b"}]})
    left = _left(policy, two)[1]["spec"]
    assert left["volumes"] == [{"name": "certs", "configMap": {"name": "pem"}}]
    assert [len(c["volumeMounts"]) for c in left["containers"]] == [1, 1]
    assert _left(policy, _pod({"containers": []}))[0] == "unchanged"


def test_a_key_with_the_element_in_it_is_added_for_each() -> None:
    loop = {"list": "request.object.spec.containers",
            "patchStrategicMerge": {"metadata": {"annotations": {"x.io/{{element.name}}": "set"}}}}  # fmt: skip
    policy = _policy({"foreach": [loop]})
    spec = {"containers": [{"name": "a"}, {"name": "b"}]}
    wanted = {"x.io/a": "set", "x.io/b": "set"}
    assert _left(policy, _pod(spec))[1]["metadata"]["annotations"] == wanted
    assert _left(policy, _pod(spec, annotations={"c": "d"}))[1]["metadata"]["annotations"] == {"c": "d", **wanted}
    assert _left(policy, _pod({"containers": [{"name": None}]}))[0] == "refused"


def test_entries_of_a_foreach_are_one_patch_where_the_rule_asks_about_what_the_first_changes() -> None:
    """The library's rule that takes hostPath volumes out, and then what mounts them."""
    context = [{"name": "names", "variable": {"jmesPath": "request.object.spec.volumes[?hostPath].name"}}]
    pre = {"all": [{"key": "{{ length(names) }}", "operator": "GreaterThan", "value": 0}]}
    first = {"list": "request.object.spec.volumes[]", "order": "Descending",
             "preconditions": {"all": [{"key": "hostPath", "operator": "AnyIn", "value": "{{ element.keys(@) }}"}]},
             "patchesJson6902": '- path: /spec/volumes/{{elementIndex}}\n  op: remove\n'}  # fmt: skip
    mounts = {"list": "element.volumeMounts || `[]`", "order": "Descending",
              "preconditions": {"all": [{"key": "{{element.name}}", "operator": "AnyIn", "value": "{{ names }}"}]},
              "patchesJson6902": "- path: /spec/containers/{{elementIndex0}}/volumeMounts/{{elementIndex1}}\n"
                                 "  op: remove\n"}  # fmt: skip
    second = {"list": "request.object.spec.containers[]", "foreach": [mounts]}
    policy = _policy({"foreach": [first, second]}, context=context, preconditions=pre)
    assert len(km.compile_policy(policy).objects[0]["spec"]["mutations"]) == 1
    spec = {"volumes": [{"name": "h", "hostPath": {"path": "/"}}, {"name": "e", "emptyDir": {}}],
            "containers": [{"name": "a", "volumeMounts": [{"name": "h"}, {"name": "e"}]}, {"name": "b"}]}  # fmt: skip
    assert _left(policy, _pod(spec))[1]["spec"] == {
        "volumes": [{"name": "e", "emptyDir": {}}],
        "containers": [{"name": "a", "volumeMounts": [{"name": "e"}]}, {"name": "b"}],
    }
    # Taken the other way round the volumes are read after nothing has changed them, and that is all right too.
    assert km.compile_policy(_policy({"foreach": [second, first]}, context=context, preconditions=pre)).objects
    again = {**first, "list": "request.object.spec.volumes[?emptyDir]"}  # reads what the first one changes
    assert "what an entry after it reads" in _refused({"foreach": [first, again]}, context=context, preconditions=pre)


def test_images_are_those_that_were_sent_so_a_rule_after_one_that_changes_them_is_refused() -> None:
    def loop(group: str) -> Obj:
        image = "r.io/{{ images." + group + '."{{element.name}}".path }}'
        patch = {"spec": {group: [{"name": "{{ element.name }}", "image": image}]}}
        return {"foreach": [{"list": f"request.object.spec.{group}", "patchStrategicMerge": patch}]}

    spec = {"containers": [{"name": "a", "image": "ghcr.io/x/y:1"}], "initContainers": [{"name": "b", "image": "z"}]}
    left = _left(_policy(loop("containers"), loop("initContainers")), _pod(spec))[1]["spec"]
    assert (left["containers"][0]["image"], left["initContainers"][0]["image"]) == ("r.io/x/y", "r.io/z")
    twice = km.compile_policy(_policy(loop("containers"), loop("containers")))
    assert not twice.rules[0].refused and "images after a rule that changes them" in twice.rules[1].refused


@pytest.mark.parametrize(
    ("text", "reads", "images"),
    [
        ("request.object.spec.volumes[?hostPath].name", {("spec", "volumes")}, 0),
        ("request.operation", set(), 0),
        ("request.oldObject.spec.a", set(), 0),
        ("request.object", {()}, 0),
        ("request", {()}, 0),
        ("request.object.spec.a || request.object.spec.b", {("spec", "a"), ("spec", "b")}, 0),
        ("length(request.object.spec.a[].b)", {("spec", "a")}, 0),
        ("request.object.spec.[a, b][]", {("spec", "a"), ("spec", "b")}, 0),
        ("request.object.spec | a.b", {("spec",)}, 0),
        ("{x: request.object.spec.a}", {("spec", "a")}, 0),
        ("request.object.spec.a[0].b", {("spec", "a")}, 0),
        ("other", {()}, 0),
        ("known.x", {("spec", "k")}, 0),
        ("images.containers", set(), 3),
        ("to_string(images)", set(), 9),
        ("a.b(", {()}, 0),
    ],
)
def test_what_an_expression_reads_is_told_and_what_cannot_be_told_is_the_whole_object(
    text: str, reads: set[tuple[str, ...]], images: int
) -> None:
    got, pictures = km._reads([text], {"known": frozenset({("spec", "k")})})
    assert got == reads and len(pictures) == images


@pytest.mark.parametrize(
    ("part", "changes"),
    [
        ({"patchStrategicMerge": {"spec": {"+(a)": 1, "(b)": 2, "c": {}}}}, {("spec", "a"), ("spec", "c")}),
        ({"patchStrategicMerge": {"spec": {"l": [{"x": 1}]}}}, {("spec", "l")}),
        ({"patchStrategicMerge": {"metadata": {"labels": {"{{ x }}": "1"}}}}, {("metadata", "labels")}),
        ({"patchesJson6902": "- {op: replace, path: /spec/l/0/x, value: 1}"}, {("spec", "l", "*", "x")}),
        ({"patchesJson6902": "- {op: remove, path: '/spec/l/{{elementIndex}}'}"}, {("spec", "l")}),
        ({"patchesJson6902": "- {op: add, path: /spec/a~1b, value: 1}"}, {("spec", "a/b")}),
        ({"patchesJson6902": "- {op: remove, path: 'x'}"}, {()}),
        ({"patchesJson6902": "{{"}, {()}),
        ({"foreach": [{"patchesJson6902": "- {op: remove, path: /a}"}, {"foreach": [None]}]}, {("a",), ()}),
    ],
)
def test_what_a_patch_changes_is_told_and_what_cannot_be_told_is_the_whole_object(
    part: Obj, changes: set[tuple[str, ...]]
) -> None:
    assert km._changes(part) == changes


def test_a_foreach_merges_each_element_into_the_one_of_its_name_and_orders_them_as_kyverno_does() -> None:
    overlay = {"spec": {"containers": [{"(name)": "{{ element.name }}", "image": "reg/{{ element.image }}"}]}}
    outcome, spec = _each({"patchStrategicMerge": overlay}, {"containers": _CONTAINERS}, "Pod")
    assert outcome == "mutated"
    assert [(c["name"], c["image"]) for c in spec["containers"]] == [("x", "reg/ix"), ("y", "reg/iy"), ("z", "reg/iz")]
    # From the first to the last, each goes to the front in turn, and the last one taken ends up first.
    spec = _each({"order": "Ascending", "patchStrategicMerge": overlay}, {"containers": _CONTAINERS}, "Pod")[1]
    assert [c["name"] for c in spec["containers"]] == ["z", "y", "x"]
    # An element the preconditions leave out stays behind the ones that were merged.
    pre = {"all": [{"key": "{{ element.name }}", "operator": "NotEquals", "value": "y"}]}
    spec = _each({"preconditions": pre, "patchStrategicMerge": overlay}, {"containers": _CONTAINERS}, "Pod")[1]
    assert [(c["name"], c["image"]) for c in spec["containers"]] == [("x", "reg/ix"), ("z", "reg/iz"), ("y", "iy")]
    # A kind kustomize has no schema for would have its list replaced by the patch's: not followed.
    assert _each({"patchStrategicMerge": overlay}, {"containers": _CONTAINERS})[0] == "refused"


def test_a_foreach_within_a_foreach_goes_through_both_indexes() -> None:
    inner = {"list": "element.env", "order": "Descending",
             "patchesJson6902": "- op: remove\n  path: /spec/containers/{{elementIndex0}}/env/{{elementIndex1}}\n"}  # fmt: skip  # noqa: E501
    spec = {"containers": [{"name": "x", "env": [{"name": "a"}, {"name": "b"}]}, {"name": "y", "env": []}]}
    assert _each({"foreach": [inner]}, spec) == (
        "mutated",
        {"containers": [{"name": "x", "env": []}, {"name": "y", "env": []}]},
    )


# -- rules that follow one that is left out, and rules with targets ----------------------------------------------------


def test_a_rule_after_one_with_targets_or_for_another_kind_is_still_compiled() -> None:
    existing = {"targets": [{"apiVersion": "v1", "kind": "Secret"}], "patchStrategicMerge": {"data": {"a": "b"}}}
    plain = {"patchStrategicMerge": {"metadata": {"labels": {"b": "c"}}}}
    made = km.compile_policy(_policy(existing, plain))
    assert [bool(c.expressions) for c in made.rules] == [False, True]
    assert "controller" in made.rules[0].refused and "policy mutate" in made.rules[0].refused
    policy = _policy({"patchStrategicMerge": {"a": "$(b)"}}, plain)
    policy["spec"]["rules"][1]["match"] = {"any": [{"resources": {"kinds": ["Service"]}}]}
    assert [bool(c.expressions) for c in km.compile_policy(policy).rules] == [False, True]


def _secret(name: str, namespace: str = "ns1", **meta: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": namespace, **meta}}


def _targets_policy(**target: Any) -> Obj:
    overlay = {
        "metadata": {"labels": {"from": "{{ request.object.metadata.name }}", "was": "{{ target.metadata.name }}"}}
    }
    mutate = {"targets": [{"apiVersion": "v1", "kind": "Secret", **target}], "patchStrategicMerge": overlay}
    return _policy(mutate, kinds=("ConfigMap",))


def test_a_rule_with_targets_is_read_for_the_object_admitted_against_the_others() -> None:
    pre = {"all": [{"key": "{{ target.metadata.labels.skip || '' }}", "operator": "NotEquals", "value": "yes"}]}
    policy = _targets_policy(namespace="{{ request.object.metadata.namespace }}", name="s*", preconditions=pre)
    rules = km.compile_existing(policy)
    assert [e.refused for e in rules] == [""]
    trigger = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "trig", "namespace": "ns1"}}
    others = [_secret("s1"), _secret("s2", labels={"skip": "yes"}), _secret("s3", "ns2"), _secret("x4"), trigger]
    rows = km.existing(rules, trigger, others)
    assert [(r["name"], r["outcome"]) for r in rows] == [("s1", "mutated"), ("s2", "unchanged")]
    assert rows[0]["left"]["metadata"]["labels"] == {"from": "trig", "was": "s1"}
    assert others[0] == _secret("s1")  # the object given is not changed
    # The rule is for ConfigMaps: a Secret that is admitted sets nothing off.
    assert km.existing(rules, _secret("s9"), others) == []


def test_an_element_with_a_condition_and_a_name_of_its_own_moves_what_it_finds_to_the_front() -> None:
    """Kyverno gives each copy of the element the name of what met the condition. One with a name is then not empty,
    so it is merged, changes nothing, and kustomize puts what it was merged into first. Held to Kyverno 1.19.2."""
    busybox, first, second = (
        {"name": n, "image": i} for n, i in (("b", "busybox"), ("c", "nginx:1"), ("d", "nginx:2"))
    )

    def order(patch: Obj, *there: Obj) -> list[str]:
        outcome, left = _psm({"spec": {"initContainers": [patch]}}, _pod({"initContainers": list(there)}))
        assert outcome in {"mutated", "unchanged"} and all(c in there for c in left["spec"]["initContainers"])
        return [c["name"] for c in left["spec"]["initContainers"]]

    named = {"(image)": "nginx*", "name": "a"}
    assert order(named, busybox, first, second) == ["c", "d", "b"]
    assert order({**named, "name": "b"}, busybox, first) == ["c", "b"]
    assert order(named, busybox) == ["b"]
    assert order({"(image)": "nginx*"}, busybox, first) == ["b", "c"]  # without a name nothing is left of it


def test_a_value_that_holds_a_variable_is_read_also_where_an_anchor_leaves_the_rule_out() -> None:
    """Kyverno puts the values in before it looks at an anchor, and reads a text again that then holds a variable. One
    of a field that is not there ends the rule in an error, whatever the anchor says."""
    overlay = {"metadata": {"labels": {"<(a)": "x", "b": "v-{{ request.object.spec.x }}"}}}
    for label, value, outcome in [("x", "y", "mutated"), ("q", "y", "unchanged"), ("x", "{{ no }}", "refused"),
                                  ("q", "{{ request.object.no }}", "refused")]:  # fmt: skip
        got = _psm(overlay, _pod({"containers": [], "x": value}, labels={"a": label}))
        assert got[0] == outcome, (label, value, got)
        assert outcome != "refused" or "cannot tell" in got[1]


def test_a_rule_with_targets_too_long_to_read_is_undetermined_and_stops_nothing_after_it() -> None:
    text = "{{ target.data.k%d || 'x' }}-{{ request.object.metadata.name }}"
    labels = {f"l{i}": text % i for i in range(400)}
    policy = _policy({"targets": [{"apiVersion": "v1", "kind": "Secret"}],
                      "patchStrategicMerge": {"metadata": {"labels": labels}}},
                     {"targets": [{"apiVersion": "v1", "kind": "Pod"}],
                      "patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}}, kinds=("ConfigMap",))  # fmt: skip
    rules = km.compile_existing(policy)
    assert [e.refused for e in rules] == ["", ""] and len(rules[0].patches[0]) > 100_000
    trigger = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "trig", "namespace": "ns1"}}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "ns1"}}
    rows = km.existing(rules, trigger, [_secret("s1"), pod])
    assert [(r["name"], r["outcome"], r.get("why")) for r in rows] == [
        ("s1", "undetermined", "the expression is too long"), ("p", "mutated", None)]  # fmt: skip


def test_two_targets_on_one_object_are_not_put_in_an_order() -> None:
    policy = _targets_policy(name="s1")
    policy["spec"]["rules"][0]["mutate"]["targets"].append({"apiVersion": "v1", "kind": "Secret", "name": "s*"})
    trigger = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "trig", "namespace": "ns1"}}
    rows = km.existing(km.compile_existing(policy), trigger, [_secret("s1"), _secret("s2")])
    assert sorted((r["name"], r["outcome"]) for r in rows) == [
        ("s1", "undetermined"),
        ("s1", "undetermined"),
        ("s2", "mutated"),
    ]


def test_a_target_by_selector_or_with_a_context_is_not_followed() -> None:
    by_label = km.compile_existing(_targets_policy(selector={"matchLabels": {"a": "b"}}))
    assert "selector" in by_label[0].refused
    looked_up = km.compile_existing(_targets_policy(context=[{"name": "c", "configMap": {"name": "x"}}]))
    assert "context in a target" in looked_up[0].refused


def test_mutate_prints_the_targets_a_rule_changes_and_compile_says_it_needs_a_controller(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(_targets_policy(name="s*")), encoding="utf-8")
    trigger = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "trig", "namespace": "ns1"}}
    (tmp_path / "all.yaml").write_text(yaml.safe_dump_all([trigger, _secret("s1"), _secret("x2")]), encoding="utf-8")
    files = ["-p", str(tmp_path / "policy.yaml"), "-f", str(tmp_path / "all.yaml")]
    assert main(["policy", "mutate", *files, "--diff"]) == 0
    said = capsys.readouterr().out
    assert "+++ Secret/s1 (as p / r0 leaves it once ConfigMap/trig is admitted)" in said and "+    was: s1" in said
    assert "Secret/x2" not in said and "1 objects changed once another is admitted" in said
    assert main(["--format", "json", "policy", "mutate", *files]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["summary"]["existing"] == {"mutated": 1, "refused": 0, "undetermined": 0}
    assert body["existing"][0]["left"]["metadata"]["labels"] == {"from": "trig", "was": "s1"}
    assert main(["policy", "compile", "-f", str(tmp_path / "policy.yaml")]) == 1
    assert "it takes a controller" in capsys.readouterr().err


def _free(spec: Obj) -> Obj:
    return {
        "apiVersion": "example.com/v1",
        "kind": "Free",
        "metadata": {"name": "o", "namespace": "default"},
        "spec": spec,
    }


def _json(ops: list[Obj], spec: Obj) -> tuple[str, Any]:
    outcome, left = _left(_policy({"patchesJson6902": yaml.safe_dump(ops)}, kinds=("Free",)), _free(spec))
    return outcome, left["spec"] if isinstance(left, dict) else left


def test_a_json_patch_makes_the_path_it_adds_to() -> None:
    add = [{"op": "add", "path": "/spec/a/b/-", "value": "v"}]
    assert _json(add, {}) == ("mutated", {"a": {"b": ["v"]}})
    assert _json(add, {"a": None}) == ("mutated", {"a": {"b": ["v"]}})
    assert _json(add, {"a": {"b": ["x"]}}) == ("mutated", {"a": {"b": ["x", "v"]}})
    assert _json(add, {"a": {"b": {"k": 1}}}) == ("mutated", {"a": {"b": {"k": 1, "-": "v"}}})
    assert _json(add, {"a": "text"})[0] == "refused"
    # An index past the end is an error at the end of the path, and is filled up with nulls on the way to it.
    assert _json([{"op": "add", "path": "/spec/a/1", "value": "v"}], {"a": []})[0] == "refused"
    assert _json([{"op": "add", "path": "/spec/a/1", "value": "v"}], {}) == ("mutated", {"a": [None, "v"]})
    assert _json([{"op": "add", "path": "/spec/a/2/k", "value": "v"}], {"a": [1]}) == (
        "mutated",
        {"a": [1, None, {"k": "v"}]},
    )


def test_a_json_patch_lets_a_remove_of_nothing_through_and_no_replace() -> None:
    assert _json([{"op": "remove", "path": "/spec/a/b"}], {}) == ("unchanged", {})
    assert _json([{"op": "remove", "path": "/spec/a/b"}], {"a": {"b": 1, "c": 2}}) == ("mutated", {"a": {"c": 2}})
    assert _json([{"op": "remove", "path": "/spec/a/0"}], {"a": ["x", "y"]}) == ("mutated", {"a": ["y"]})
    assert _json([{"op": "replace", "path": "/spec/a", "value": 1}], {})[0] == "refused"
    assert _json([{"op": "replace", "path": "/spec/a", "value": True}], {"a": 1}) == ("mutated", {"a": True})


def test_each_operation_of_a_json_patch_reads_what_the_one_before_left() -> None:
    ops = [{"op": "add", "path": "/spec/a", "value": {"b": 1}}, {"op": "add", "path": "/spec/a/c", "value": 2}]
    assert _json(ops, {}) == ("mutated", {"a": {"b": 1, "c": 2}})
    pre = {"all": [{"key": "{{ request.object.spec.a.b || `0` }}", "operator": "Equals", "value": 0}]}
    assert "several operations" in _refused({"patchesJson6902": yaml.safe_dump(ops)}, preconditions=pre)


def test_a_policy_of_one_namespace_is_bound_to_it_and_the_version_is_as_asked() -> None:
    policy = _policy({"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}})
    policy.update(kind="Policy")
    policy["metadata"]["namespace"] = "shop"
    made = km.compile_policy(policy, version="v1beta1")
    assert {o["apiVersion"] for o in made.objects} == {"admissionregistration.k8s.io/v1beta1"}
    assert made.objects[1]["spec"]["matchResources"]["namespaceSelector"]["matchLabels"] == {
        "kubernetes.io/metadata.name": "shop"
    }
    assert km.compile_policy(policy).objects[0]["apiVersion"] == "admissionregistration.k8s.io/v1"
    with pytest.raises(km.Refused):
        km.compile_policy(policy, version="v2")


def test_every_compiled_expression_is_cel_this_reader_takes() -> None:
    for case in RECORD["cases"]:
        for mutation in km.compile_policy(case["policy"]).objects[0]["spec"]["mutations"]:
            cel.parse(mutation["jsonPatch"]["expression"])


# -- a MutatingAdmissionPolicy, from files -----------------------------------------------------------------------------


def _native(*expressions: str, **spec: Any) -> list[Obj]:
    rules = [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}]
    made = {"matchConstraints": {"resourceRules": rules}, **spec,
            "mutations": [{"patchType": "JSONPatch", "jsonPatch": {"expression": e}} for e in expressions]}  # fmt: skip
    return [
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingAdmissionPolicy", "metadata": {"name": "m"},
         "spec": made},
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingAdmissionPolicyBinding",
         "metadata": {"name": "m"}, "spec": {"policyName": "m"}},
    ]  # fmt: skip


def test_a_mutation_reads_the_object_the_one_before_it_left() -> None:
    first = '[JSONPatch{op: "add", path: "/metadata/labels", value: {"a": "1"}}]'
    second = '[JSONPatch{op: "add", path: "/metadata/labels/b", value: has(object.metadata.labels) ? "saw" : "no"}]'
    policy, binding = _native(first, second)
    got = mutating.mutate(policy, [binding], vap.Request(_pod()))
    assert got.outcome == "mutated" and got.object["metadata"]["labels"] == {"a": "1", "b": "saw"}
    assert got.changed == [True, True]


def test_a_patch_that_does_not_apply_refuses_or_is_ignored_by_the_failure_policy() -> None:
    missing = '[JSONPatch{op: "add", path: "/metadata/labels/a", value: "1"}]'
    policy, binding = _native(missing)
    assert mutating.mutate(policy, [binding], vap.Request(_pod())).outcome == "refused"
    policy, binding = _native(missing, failurePolicy="Ignore")
    assert mutating.mutate(policy, [binding], vap.Request(_pod())).outcome == "unchanged"
    # Without a binding a policy does nothing, and one that is not for the kind is not asked.
    assert mutating.mutate(policy, [], vap.Request(_pod())).outcome == "not-matched"
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s", "namespace": "default"}}
    assert mutating.mutate(policy, [binding], vap.Request(service)).outcome == "not-matched"


def test_true_is_not_one_and_an_apply_configuration_is_not_followed() -> None:
    policy, binding = _native('[JSONPatch{op: "add", path: "/spec/x", value: true}]')
    got = mutating.mutate(policy, [binding], vap.Request(_pod({"x": 1})))
    assert got.outcome == "mutated" and got.object["spec"]["x"] is True
    policy["spec"]["mutations"] = [
        {"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": "Object{}"}}
    ]
    assert mutating.mutate(policy, [binding], vap.Request(_pod())).outcome == "undetermined"


def test_json_patch_operations_as_the_api_server_applies_them() -> None:
    o = {"a": {"b": [1, 2]}, "c": 1}
    assert mutating.apply_patch(o, [{"op": "add", "path": "/a/b/-", "value": 3}])["a"]["b"] == [1, 2, 3]
    assert mutating.apply_patch(o, [{"op": "add", "path": "/a/b/0", "value": 0}])["a"]["b"] == [0, 1, 2]
    assert mutating.apply_patch(o, [{"op": "move", "from": "/a/b/1", "path": "/a/b/0"}])["a"]["b"] == [2, 1]
    assert mutating.apply_patch(o, [{"op": "remove", "path": "/c"}]) == {"a": {"b": [1, 2]}}
    assert mutating.apply_patch(o, [{"op": "add", "path": "/k~1x", "value": 1}])["k/x"] == 1
    # A test that fails leaves the object as it was, whatever came before it in the patch.
    assert mutating.apply_patch(o, [{"op": "remove", "path": "/c"}, {"op": "test", "path": "/a", "value": 1}]) == o
    wrong: list[list[Obj]] = [
        [{"op": "add", "path": "/x/y", "value": 1}],
        [{"op": "remove", "path": "/x"}],
        [{"op": "add", "path": "/a/b/5", "value": 1}],
        [{"op": "replace", "path": "/x", "value": 2}],
    ]
    for bad in wrong:
        with pytest.raises(mutating.PatchError):
            mutating.apply_patch(o, bad)
    assert o == {"a": {"b": [1, 2]}, "c": 1}  # the object given is never changed


# -- the commands ----------------------------------------------------------------------------------------------------


def _files(tmp_path: Path) -> tuple[Path, Path]:
    existing = {"targets": [{"apiVersion": "v1", "kind": "Secret"}], "patchStrategicMerge": {"data": {}}}
    always = {"patchStrategicMerge": {"spec": {"containers": [{"(name)": "*", "imagePullPolicy": "Always"}]}}}
    policy = _policy(always, existing)
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    (tmp_path / "pods.yaml").write_text(yaml.safe_dump_all([_pod(), _pod({"containers": [{"image": "x"}]})]), "utf-8")
    return tmp_path / "policy.yaml", tmp_path / "pods.yaml"


def test_compile_writes_the_mutating_policy_and_says_what_it_needs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy, _ = _files(tmp_path)
    out = tmp_path / "out.yaml"
    assert main(["policy", "compile", "-f", str(policy), "-o", str(out), "--mutating-api", "v1beta1"]) == 1
    said = capsys.readouterr().out
    assert "1 of 2 mutate rules compiled to 2 objects" in said and "Kubernetes 1.35, with" in said
    assert "mutate.targets" in said
    made = list(yaml.safe_load_all(out.read_text(encoding="utf-8")))
    assert [o["kind"] for o in made] == ["MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"]
    assert made[0]["apiVersion"] == "admissionregistration.k8s.io/v1beta1"
    assert main(["--format", "json", "policy", "compile", "-f", str(policy)]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["summary"]["mutate"] == {
        "rules": 2, "compiled": 1, "notCompiled": 1, "needs": "MutatingAdmissionPolicy v1: Kubernetes 1.36 or newer"
    }  # fmt: skip


def test_mutate_prints_what_changes_and_refuses_what_it_cannot_follow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy, pods = _files(tmp_path)
    assert main(["policy", "mutate", "-p", str(policy), "-f", str(pods), "--diff"]) == 1  # the pod without a name
    said = capsys.readouterr().out
    assert "+    imagePullPolicy: Always" in said and "refused: Pod/o" in said
    assert "rules with targets: 0 objects changed" in said  # the second rule is read too, and finds no Secret
    (tmp_path / "one.yaml").write_text(yaml.safe_dump(_pod()), encoding="utf-8")
    assert main(["--format", "json", "policy", "mutate", "-p", str(policy), "-f", str(tmp_path / "one.yaml")]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["summary"]["mutated"] == 1 and body["left"][0]["spec"]["containers"][0]["imagePullPolicy"] == "Always"
    assert main(["policy", "mutate", "-p", str(pods), "-f", str(pods)]) == 2  # no policy among the files


def test_a_kyverno_test_of_a_mutate_rule_is_held_to_its_patched_object(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    here = tmp_path / "t"
    here.mkdir()
    policy = _policy({"patchStrategicMerge": {"metadata": {"labels": {"+(team)": "x"}}}})
    (here / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    has = _pod(labels={"team": "y"})
    has["metadata"]["name"] = "has"
    (here / "resources.yaml").write_text(yaml.safe_dump_all([_pod(), has]), encoding="utf-8")
    (here / "patched.yaml").write_text(yaml.safe_dump(_pod(labels={"team": "x"})), encoding="utf-8")
    results = [
        {"policy": "p", "rule": "r0", "kind": "Pod", "resources": ["o"], "patchedResources": "patched.yaml",
         "result": "pass"},
        {"policy": "p", "rule": "r0", "kind": "Pod", "resources": ["has"], "result": "skip"},
    ]  # fmt: skip
    test = {"policies": ["policy.yaml"], "resources": ["resources.yaml"], "results": results}
    (here / "kyverno-test.yaml").write_text(yaml.safe_dump(test), encoding="utf-8")
    assert main(["policy", "test", "-f", str(here), "--root", str(here)]) == 0
    assert "2 expected results met" in capsys.readouterr().out
    (here / "patched.yaml").write_text(yaml.safe_dump(_pod(labels={"team": "other"})), encoding="utf-8")
    assert main(["policy", "test", "-f", str(here), "--root", str(here)]) == 1
    assert "not the one the test expects" in capsys.readouterr().out


# -- what a review found (RTM-01 to RTM-10) ----------------------------------------------------------------------------


def test_a_value_that_holds_braces_is_not_put_into_a_text() -> None:
    inside = "pre-{{ request.object.spec.v }}"
    # Kyverno looks a value up again where it is itself one {{ }}, and takes the backslash off \\{{: whoever sends
    # the object would decide what the patch says. The request is refused, in a text of an overlay and of a patch.
    for sent in ("{{ request.object.metadata.name }}", "{{ request.object.nothing }}", "\\{{ a }}", "a{{b"):
        outcome, why = _out(inside, {"v": sent})
        assert outcome == "refused" and "cannot tell" in why, sent
        quoted = '- op: add\n  path: /spec/out\n  value: "{{ request.object.spec.v }}"\n'
        outcome, why = _left(_policy({"patchesJson6902": quoted}, kinds=("Thing",)), _thing({"v": sent}))
        assert outcome == "refused" and "cannot tell" in why, sent
    # Braces that come together across the end of a value are a variable to Kyverno as well.
    assert _out("{{ request.object.spec.v }}{ request.object.metadata.name }}", {"v": "{"})[0] == "refused"
    assert _out(inside, {"v": "a{b}"}) == ("mutated", "pre-a{b}")
    # A leaf that is one variable and nothing else keeps its value as it is, braces and all: Kyverno does too.
    assert _out("{{ request.object.spec.v }}", {"v": "{{ request.object.metadata.name }}"}) == (
        "mutated", "{{ request.object.metadata.name }}")  # fmt: skip


def test_a_whole_number_too_long_for_a_float_is_not_written_into_a_text() -> None:
    inside = "n{{ request.object.spec.v }}"
    assert _left(_policy({"patchStrategicMerge": {"spec": {"out": inside}}}, kinds=("Thing",)),
                 _thing({"v": 9007199254740991}), cli=False)[1]["spec"]["out"] == "n9007199254740991"  # fmt: skip
    for cli in (True, False):
        outcome, why = _left(_policy({"patchStrategicMerge": {"spec": {"out": inside}}}, kinds=("Thing",)),
                             _thing({"v": 9007199254740993}), cli=cli)  # fmt: skip
        assert outcome == "refused" and "cannot tell" in why
    # A float is written in digits up to 1e15; past that Go writes an exponent, and that is not followed.
    assert _out(inside, {"v": 1e14}) == ("mutated", "n100000000000000")
    assert _out(inside, {"v": 1e16})[0] == "refused"


def test_an_add_if_absent_under_one_in_an_element_of_a_list_is_not_compiled() -> None:
    element = {"(image)": "*:latest", "+(securityContext)": {"+(runAsNonRoot)": True}}
    assert "a +() under a +()" in _refused({"patchStrategicMerge": {"spec": {"containers": [element]}}})
    # Outside a list there is one object to decide on, and the two are followed.
    overlay = {"metadata": {"+(labels)": {"+(a)": "x"}}}
    assert _psm(overlay, _pod())[1]["metadata"]["labels"] == {"a": "x"}
    assert _psm(overlay, _pod(labels={"b": "y"}))[0] == "unchanged"


def test_a_variable_in_a_comment_of_a_json_patch_is_refused() -> None:
    for text in ("# uses {{ request.object.metadata.labels.none }}\n- op: add\n  path: /spec/q\n  value: v\n",
                 "- op: add  # {{ request.object.metadata.labels.none }}\n  path: /spec/q\n  value: v\n"):  # fmt: skip
        assert "in a comment" in _refused({"patchesJson6902": text})


def test_both_kinds_of_patch_in_one_rule_are_refused() -> None:
    both = {"patchStrategicMerge": {"metadata": {"labels": {"l": "x"}}},
            "patchesJson6902": '- {op: add, path: /metadata/labels/j, value: "1"}'}  # fmt: skip
    assert "more than one of" in _refused(both)


def test_operations_without_variables_are_made_one_after_another() -> None:
    # Two fields of one element, two elements, and two keys of a map that is not there: each operation reads what
    # the one before it left, as Kyverno's does, and no request is refused for it.
    ops = [{"op": "add", "path": "/spec/containers/0/args/-", "value": "last"},
           {"op": "replace", "path": "/spec/containers/0/image", "value": "new"},
           {"op": "add", "path": "/metadata/labels/q", "value": "x"},
           {"op": "add", "path": "/metadata/labels/r", "value": "z"}]  # fmt: skip
    policy = _policy({"patchesJson6902": yaml.safe_dump(ops)})
    made = km.compile_policy(policy)
    assert len(made.objects[0]["spec"]["mutations"]) == 4 and not made.rules[0].notes, made.rules[0].notes
    outcome, left = _left(policy, _pod({"containers": [{"name": "a", "image": "nginx", "args": ["x"]}]}))
    assert outcome == "mutated" and left["metadata"]["labels"] == {"q": "x", "r": "z"}
    assert left["spec"]["containers"] == [{"name": "a", "image": "new", "args": ["x", "last"]}]


def test_operations_that_have_to_be_one_patch_reach_into_two_elements_and_compile_says_what_is_refused() -> None:
    ops = [{"op": "add", "path": "/spec/containers/0/tag", "value": "{{ request.object.metadata.name }}"},
           {"op": "add", "path": "/spec/containers/1/tag", "value": "t"}]  # fmt: skip
    policy = _policy({"patchesJson6902": json.dumps(ops)}, kinds=("Thing",))
    made = km.compile_policy(policy)
    assert len(made.objects[0]["spec"]["mutations"]) == 1
    said = " ".join(made.rules[0].notes)
    assert "made as one patch" in said and "is refused, not let through" in said
    outcome, left = _left(policy, _thing({"containers": [{"name": "a"}, {"name": "b"}]}))
    assert outcome == "mutated" and [c["tag"] for c in left["spec"]["containers"]] == ["o", "t"]
    # With one element the second operation would make the list longer, and the first would read that: refused.
    assert _left(policy, _thing({"containers": [{"name": "a"}]}))[0] == "refused"
    # An operation on an element's own place moves the others: not one patch, and with a variable not compiled.
    ops[1] = {"op": "remove", "path": "/spec/containers/1"}
    assert "several operations on one path" in _refused({"patchesJson6902": json.dumps(ops[:1] * 2)})
    assert _left(_policy({"patchesJson6902": json.dumps(ops)}, kinds=("Thing",)),
                 _thing({"containers": [{"name": "a"}, {"name": "b"}]}))[0] == "refused"  # fmt: skip


def test_a_json_pointer_has_its_tilde_and_slash_escaped() -> None:
    overlay = {"metadata": {"annotations": {"a~1b/c": "x"}}}
    outcome, left = _psm(overlay, _pod(annotations={"a~1b/c": "old", "a/b/c": "other"}))
    assert outcome == "mutated" and left["metadata"]["annotations"] == {"a~1b/c": "x", "a/b/c": "other"}


def test_an_add_at_the_end_of_a_list_by_its_index_appends() -> None:
    assert _json([{"op": "add", "path": "/spec/l/2", "value": "c"}], {"l": ["a", "b"]}) == (
        "mutated", {"l": ["a", "b", "c"]})  # fmt: skip


def test_the_policy_is_asked_on_create_and_update_and_never_twice_in_one_request() -> None:
    made = km.compile_policy(_policy({"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}}))
    spec = made.objects[0]["spec"]
    assert [r["operations"] for r in spec["matchConstraints"]["resourceRules"]] == [["CREATE", "UPDATE"]]
    assert spec["reinvocationPolicy"] == "Never" and spec["failurePolicy"] == "Fail"
    assert "paramKind" not in spec and "paramRef" not in made.objects[1]["spec"]
    old = _pod()
    req = vap.Request(_pod(labels={"x": "y"}), old=old, operation="UPDATE", user={"username": "", "groups": []})
    got = mutating.mutate(made.objects[0], made.objects[1:], req)
    assert got.outcome == "mutated" and got.object["metadata"]["labels"] == {"x": "y", "a": "b"}


def test_a_rule_after_a_rule_that_was_left_out_for_coming_after_one_is_left_out_too() -> None:
    plain = {"patchStrategicMerge": {"metadata": {"labels": {"b": "c"}}}}
    policy = _policy({"patchStrategicMerge": {"a": "$(b)"}}, plain, plain)
    for rule, kinds in zip(policy["spec"]["rules"], (["Pod"], ["Pod", "Service"], ["Service"]), strict=True):
        rule["match"] = {"any": [{"resources": {"kinds": kinds}}]}
    made = km.compile_policy(policy)
    # The second is left out for the first; a Service would have come to the third changed by the second.
    assert [bool(c.expressions) for c in made.rules] == [False, False, False]
    assert "it comes after the rule r1" in made.rules[2].refused


def _two_policies(tmp_path: Path, second: Obj) -> Path:
    first = _policy({"patchStrategicMerge": {"metadata": {"labels": {"+(owner)": "from-aa"}}}})
    first["metadata"]["name"] = "aa"
    other = _policy(second)
    other["metadata"]["name"] = "zz"
    (tmp_path / "two.yaml").write_text(yaml.safe_dump_all([other, first]), encoding="utf-8")
    (tmp_path / "pod.yaml").write_text(yaml.safe_dump(_pod()), encoding="utf-8")
    return tmp_path / "two.yaml"


def test_two_policies_that_write_one_place_are_named_and_the_object_is_not_determined(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    two = _two_policies(tmp_path, {"patchStrategicMerge": {"metadata": {"labels": {"+(owner)": "from-zz"}}}})
    assert main(["policy", "compile", "-f", str(two), "-o", str(tmp_path / "out.yaml")]) == 0
    said = capsys.readouterr().out
    assert "aa / r0: zz / r0 writes metadata.labels.owner too" in said and "zz / r0: aa / r0 writes" in said
    assert main(["policy", "mutate", "-p", str(two), "-f", str(tmp_path / "pod.yaml"), "--diff"]) == 5
    said = capsys.readouterr().out
    assert "undetermined: Pod/o: what aa.mutate, zz.mutate leave depends on which of them comes first" in said
    # Two policies that write two places leave one object whichever comes first: determined, and no note.
    two = _two_policies(tmp_path, {"patchStrategicMerge": {"metadata": {"labels": {"team": "x"}}}})
    assert main(["policy", "compile", "-f", str(two), "-o", str(tmp_path / "out.yaml")]) == 0
    assert "writes" not in capsys.readouterr().out
    assert main(["--format", "json", "policy", "mutate", "-p", str(two), "-f", str(tmp_path / "pod.yaml")]) == 0
    assert json.loads(capsys.readouterr().out)["left"][0]["metadata"]["labels"] == {"owner": "from-aa", "team": "x"}
    # One that reads what the other writes is found too, though they write two places.
    two = _two_policies(tmp_path, {"patchStrategicMerge": {"metadata": {"labels": {"(owner)": "from-aa", "t": "x"}}}})
    assert main(["policy", "mutate", "-p", str(two), "-f", str(tmp_path / "pod.yaml"), "--diff"]) == 5
    assert "depends on which of them comes first" in capsys.readouterr().out


def test_past_ten_policies_two_that_change_one_object_are_not_put_in_an_order() -> None:
    def made(n: int, label: str) -> list[Obj]:
        policy = _policy({"patchStrategicMerge": {"metadata": {"labels": {label: "x"}}}})
        policy["metadata"]["name"] = f"p{n:02d}"
        return km.compile_policy(policy).objects

    idle = [o for n in range(11) for o in made(n, "a")]
    policies = [o for o in idle if o["kind"] == "MutatingAdmissionPolicy"]
    bindings = [o for o in idle if o["kind"] != "MutatingAdmissionPolicy"]
    got = mutating.mutate_all(policies, bindings, vap.Request(_pod(), user={"username": "", "groups": []}))
    assert got.outcome == "mutated" and got.by == ["p00.mutate"]  # the others find the label written
    more = made(11, "b")
    got = mutating.mutate_all([*policies, more[0]], [*bindings, more[1]],
                              vap.Request(_pod(), user={"username": "", "groups": []}))  # fmt: skip
    assert got.outcome == "undetermined" and "not worked through" in got.why[0]


def test_an_object_a_rule_that_is_not_compiled_is_for_is_not_determined(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for_pods = {"patchStrategicMerge": {"metadata": {"labels": {"u": "{{ request.roles[0] }}"}}}}
    policy = _policy({"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}}, for_pods)
    policy["spec"]["rules"][0]["match"] = {"any": [{"resources": {"kinds": ["ConfigMap"]}}]}
    policy["spec"]["background"] = False
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    config = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": "default"}}
    (tmp_path / "o.yaml").write_text(yaml.safe_dump_all([_pod(), config]), encoding="utf-8")
    assert main(["policy", "mutate", "-p", str(tmp_path / "p.yaml"), "-f", str(tmp_path / "o.yaml"), "--diff"]) == 5
    said = capsys.readouterr().out
    assert "undetermined: Pod/o: p / r1 is for this kind and is not compiled: a variable with request.roles" in said
    assert "2 objects: 1 mutated, 1 undetermined" in said  # the ConfigMap is not what the missing rule is for


def test_a_kyverno_test_of_a_mutate_rule_takes_the_labels_of_the_values_file_and_leaves_out_what_is_empty() -> None:
    match = {"any": [{"resources": {"kinds": ["Pod"], "namespaceSelector": {"matchLabels": {"a": "b"}}}}]}
    remove = '- {op: remove, path: "/spec/volumes/0"}\n'
    policy = _policy({"patchesJson6902": remove})
    policy["spec"]["rules"][0]["match"] = match
    o = _pod({"volumes": [{"name": "v"}], "containers": [{"name": "c"}]})
    left = _pod({"containers": [{"name": "c"}]})  # Kyverno's own comparison takes [] and nothing for the same
    result = {"policy": "p", "rule": "r0", "resources": ["o"], "kind": "Pod", "patchedResources": "x", "result": "pass"}

    def outcome(values: Obj | None) -> tuple[str, str]:
        row = km.run_test({"results": [result]}, [policy], [o], lambda _: [left], values)[0]
        return row["outcome"], str(row.get("why", ""))

    assert outcome({"namespaceSelector": [{"name": "default", "labels": {"a": "b"}}]})[0] == "ok"
    assert outcome(None)[0] == "differs"
    labels = {"namespaceSelector": [{"name": "default", "labels": {"a": "b"}}]}
    for operation, said in (("UPDATE", "ok"), ("DELETE", "not determined")):
        of = {"name": "o", "values": {"request.operation": operation}}
        assert outcome({**labels, "policies": [{"name": "p", "resources": [of]}]})[0] == said


def test_a_mutating_policy_with_a_parameter_brings_the_one_that_keeps_the_api_server_watching() -> None:
    policy = _policy({"patchStrategicMerge": {"metadata": {"labels": {"a": "{{ cm.data.a }}"}}}})
    policy["spec"]["rules"][0]["context"] = [{"name": "cm", "configMap": {"name": "c", "namespace": "n"}}]
    kept, binding = km.report([policy], version="v1beta1")["objects"][-2:]
    assert kept["metadata"]["name"] == binding["spec"]["policyName"] == "kube-noob-keeps-configmap-parameters"
    assert (kept["kind"], kept["apiVersion"]) == ("MutatingAdmissionPolicy", f"{km.GROUP}/v1beta1")
    assert kept["spec"]["paramKind"] == {"apiVersion": "v1", "kind": "ConfigMap"} and "paramRef" in binding["spec"]
    assert mutating.mutate(kept, [binding], vap.Request(_pod({"containers": []}))).changed == []
    without = km.report([_policy({"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}})])["objects"]
    assert len(without) == 2


# -- found by a review that asked Kyverno's command line about shapes the made-up rounds never made --------------------

CONTAINERS = [{"name": "c", "image": "nginx"}, {"name": "d", "image": "x"}]


def _merging(patch: Obj, over: str = "request.object.spec.containers", **more: Any) -> Obj:
    return {"foreach": [{"list": over, "patchStrategicMerge": patch, **more}]}


def test_a_foreach_that_merges_by_name_makes_the_list_and_the_elements_that_are_not_there() -> None:
    scratch = {"spec": {"volumes": [{"name": "{{ element.name }}", "hostPath": {"path": "/{{ element.image }}"}}]}}
    c, d = ({"name": n, "hostPath": {"path": p}} for n, p in (("c", "/nginx"), ("d", "/x")))
    other, empty = {"name": "v", "emptyDir": {}}, {"name": "d", "emptyDir": {}}
    for volumes, left in (
        (None, [c, d]), ([], [c, d]), ([other], [c, d, other]), ([other, empty], [c, {**empty, **d}, other]),
    ):  # fmt: skip
        assert _left(_policy(_merging(scratch)), _pod({"containers": CONTAINERS, "volumes": volumes}))[1]["spec"] == {
            "containers": CONTAINERS, "volumes": left}  # fmt: skip
    absent = _left(_policy(_merging(scratch)), _pod({"containers": CONTAINERS}))[1]
    assert absent["spec"]["volumes"] == [c, d]
    upwards = _left(_policy(_merging(scratch, order="Ascending")), _pod({"containers": CONTAINERS}))[1]
    assert upwards["spec"]["volumes"] == [d, c]
    assert "has an error here" in _left(_policy(_merging(scratch)), _pod({"containers": CONTAINERS, "volumes": "x"}))[1]
    twice = _pod({"containers": [CONTAINERS[0], CONTAINERS[0]]})
    assert "cannot tell how Kyverno" in _left(_policy(_merging(scratch)), twice)[1]


def test_a_foreach_makes_the_whole_way_to_a_list_that_is_not_there() -> None:
    def deployment(**spec: Any) -> Obj:
        meta = {"name": "o", "namespace": "default"}
        return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": {"l": CONTAINERS, **spec}}

    def patch(key: str) -> Obj:
        volumes = [{key: "{{ element.name }}", "hostPath": {"path": "/s"}}]
        return _merging({"spec": {"template": {"spec": {"volumes": volumes}}}}, "request.object.spec.l")

    made = {"spec": {"volumes": [{"name": n, "hostPath": {"path": "/s"}} for n in "cd"]}}
    for spec in ({}, {"template": None}):
        left = _left(_policy(patch("name"), kinds=("Deployment",)), deployment(**spec))[1]
        assert left["spec"]["template"] == made
    kept = _left(_policy(patch("name"), kinds=("Deployment",)), deployment(template={"metadata": {}}))[1]
    assert kept["spec"]["template"] == {"metadata": {}, **made}
    assert "has an error here" in _left(_policy(patch("name"), kinds=("Deployment",)), deployment(template="t"))[1]
    # A condition looks for an element and makes none.
    for spec in ({}, {"template": None}, {"template": "t"}, {"template": {"metadata": {}}}):
        assert _left(_policy(patch("(name)"), kinds=("Deployment",)), deployment(**spec))[0] == "unchanged"


def test_a_variable_that_names_nothing_is_an_error_also_where_the_patched_list_is_missing() -> None:
    lost = {"spec": {"initContainers": [{"(name)": "{{ element.name }}", "image": "{{ element.nothere }}"}]}}
    outcome, why = _left(_policy(_merging(lost)), _pod({"containers": CONTAINERS}))
    assert outcome == "refused" and "has an error here" in why


def test_an_element_more_in_a_list_and_a_merge_after_it_are_not_joined_to_one_patch() -> None:
    """Kyverno's second entry merges what the first one left, and makes one of two variables of one name."""
    add = {"op": "add", "path": "/spec/containers/{{elementIndex}}/env/-", "value": {"name": "P", "value": "new"}}
    first = {"list": "request.object.spec.containers", "patchesJson6902": json.dumps([add])}
    second = {"list": "request.object.spec.volumes",
              "patchStrategicMerge": {"metadata": {"annotations": {"{{ element.name }}": "seen"}}}}  # fmt: skip
    policy = _policy({"foreach": [first, second]})
    policy["spec"]["rules"][0]["match"]["any"][0]["resources"]["selector"] = {"matchLabels": {"a": "b"}}
    assert "several entries in one foreach" in km.compile_policy(policy).rules[0].refused
    policy["spec"]["rules"][0]["mutate"]["foreach"] = [second, second]
    assert km.compile_policy(policy).rules[0].refused  # both write one place
    label = {**second, "patchStrategicMerge": {"metadata": {"labels": {"{{ element.name }}": "seen"}}}}
    policy["spec"]["rules"][0]["mutate"]["foreach"] = [label, second]
    assert len(km.compile_policy(policy).rules[0].expressions) == 1  # neither reads or writes what the other does


def test_an_empty_list_with_two_merge_keys_is_put_where_there_is_none() -> None:
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "o", "namespace": "default"}}
    policy = _policy({"patchStrategicMerge": {"spec": {"ports": []}}}, kinds=("Service",))
    assert _left(policy, {**service, "spec": {"type": "x"}})[1]["spec"] == {"type": "x", "ports": []}
    assert _left(policy, {**service, "spec": {"ports": [{"port": 1}]}})[0] == "unchanged"
    assert "has an error here" in _left(policy, {**service, "spec": {"ports": "80"}})[1]


def test_a_merge_for_every_kind_is_refused_when_it_is_compiled_and_not_when_a_pod_is_made() -> None:
    labels = {"patchStrategicMerge": {"metadata": {"labels": {"+(team)": "x"}}}}
    every = _policy(labels, kinds=("*",))
    every["spec"]["background"] = False
    assert "by more than 8 schemas: name the kinds it is for" in km.compile_policy(every).rules[0].refused
    named = km.compile_policy(_policy(labels, kinds=("Pod", "ConfigMap", "Secret", "Service", "Namespace")))
    assert named.rules[0].expressions


def test_a_json_patch_makes_the_way_to_a_key_with_a_slash_in_it() -> None:
    def add(path: str) -> Obj:
        return {"patchesJson6902": json.dumps([{"op": "add", "path": path, "value": "x"}])}

    left = _left(_policy(add("/metadata/annotations/example.com~1owner")), _pod())[1]
    assert left["metadata"]["annotations"] == {"example.com/owner": "x"}
    assert "cannot tell how Kyverno" in _left(_policy(add("/spec/a~1b/c")), _pod())[1]
    for value in (3, {"a": "b"}, None):
        patch = json.dumps([{"op": "add", "path": "/spec/template/metadata/labels/a", "value": value}])
        assert "labels with a value that is no text" in _refused({"patchesJson6902": patch})
    for index in ("00", "+0"):  # an index to Kyverno, and a key to the rest of the world
        assert "a number written as no index is" in _refused(add(f"/spec/containers/{index}/x"))


def test_a_rule_with_targets_reads_the_images_of_the_object_that_sets_it_off() -> None:
    target = {"apiVersion": "v1", "kind": "ConfigMap", "name": "t", "namespace": "default"}
    label = {"metadata": {"labels": {"tag": "v{{ images.containers.a.tag }}"}}}
    policy = _policy({"targets": [target], "patchStrategicMerge": label})
    held = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "t", "namespace": "default"}}
    o = _pod({"containers": [{"name": "a", "image": "x:1"}]})
    row = km.existing(km.compile_existing(policy), o, [held])[0]
    assert row["outcome"] == "mutated" and row["left"]["metadata"]["labels"] == {"tag": "v1"}


def test_a_policy_whose_file_names_no_namespace_is_not_compiled_for_the_whole_cluster() -> None:
    policy = {**_policy({"patchStrategicMerge": {"metadata": {"labels": {"q": "v"}}}}), "kind": "Policy"}
    made = km.compile_policy(policy)
    assert not made.objects and "a Policy without a namespace" in made.rules[0].refused
    policy["spec"]["rules"][0]["mutate"]["targets"] = [{"apiVersion": "v1", "kind": "ConfigMap", "name": "t"}]
    assert "a Policy without a namespace" in km.compile_existing(policy)[0].refused
    del policy["spec"]["rules"][0]["mutate"]["targets"]
    asked = km.compile_policy(policy, cli=True)  # Kyverno's command line reads it as one of `default`
    assert km.rule_status(asked, "r0", _pod())[0] == "pass"
    assert km.rule_status(asked, "r0", _pod(namespace="other"))[0] == "skip"


def _tested(tmp_path: Path, results: list[Obj], policies: list[Obj], objects: list[Obj], **files: Obj) -> int:
    spec = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": {"name": "t"},
            "policies": ["policy.yaml"], "resources": ["resources.yaml"], "results": results}  # fmt: skip
    if "exception" in files:
        spec["exceptions"] = ["exception.yaml"]
    held = {"kyverno-test": [spec], "policy": policies, "resources": objects, **{k: [v] for k, v in files.items()}}
    for name, docs in held.items():
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump_all(docs))
    return main(["policy", "test", "-f", str(tmp_path)])


def test_a_kyverno_test_is_judged_as_kyverno_judges_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def pod(name: str, **meta: Any) -> Obj:
        return _pod(**{"name": name, **meta})

    label = {"patchStrategicMerge": {"metadata": {"labels": {"q": "v"}}}}
    policy = _policy(label)
    checks = _policy()
    checks["metadata"]["name"] = "p2"
    needs = {"message": "no", "pattern": {"metadata": {"labels": {"q": "v"}}}}
    checks["spec"]["rules"] = [{"name": "v", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]}, "validate": needs}]
    objects = [pod("a"), pod("b"), {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "m"}}]
    mine = {"policy": "p", "rule": "r0", "kind": "Pod", "resources": ["a"]}

    # The operation of a result about a mutate rule.
    asks = {"all": [{"key": "{{ request.operation }}", "operator": "Equals", "value": "UPDATE"}]}
    updates = _policy(label, preconditions=asks)
    for operation, result, code in ((None, "skip", 0), ("UPDATE", "pass", 0), ("UPDATE", "skip", 1),
                                    ("DELETE", "pass", 5)):  # fmt: skip
        entry = {**mine, "result": result, **({"operation": operation} if operation else {})}
        assert _tested(tmp_path, [entry], [updates], objects) == code, (operation, result)

    # A validate rule is asked about what the mutate rules of every policy of the test left.
    held = {"policy": "p2", "rule": "v", "kind": "Pod", "resources": ["a"]}
    for policies, result, code in (([policy, checks], "pass", 0), ([policy, checks], "fail", 1), ([checks], "fail", 0),
                                   ([checks, policy], "pass", 0)):  # fmt: skip
        assert _tested(tmp_path, [{**held, "result": result}], policies, objects) == code
    unknown = _policy({"patchStrategicMerge": {"kind": "x"}})
    assert _tested(tmp_path, [{**held, "result": "pass"}], [unknown, checks], objects) == 5
    assert "may change it first and is not compiled" in capsys.readouterr().out

    # A result that names no object is about each the rule is for.
    everything = {"policy": "p", "rule": "r0", "result": "pass"}
    assert _tested(tmp_path, [everything], [policy], objects) == 0
    assert "2 expected results met" in capsys.readouterr().out
    assert _tested(tmp_path, [{**everything, "result": "fail"}], [policy], objects) == 1
    assert _tested(tmp_path, [{"policy": "p2", "rule": "v", "result": "fail"}], [checks], objects) == 0
    assert "2 expected results met" in capsys.readouterr().out

    # The patched object is compared whatever word is expected.
    meta = {"name": "e", "namespace": "default"}
    about = {"any": [{"resources": {"kinds": ["Pod"], "names": ["a"]}}]}
    exception = {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": meta,
                 "spec": {"exceptions": [{"policyName": "p", "ruleNames": ["r0"]}], "match": about}}  # fmt: skip
    entry = {**mine, "result": "skip", "patchedResources": "patched.yaml"}
    assert _tested(tmp_path, [entry], [policy], objects, exception=exception, patched=pod("a")) == 0
    changed = pod("a", labels={"q": "v"})
    assert _tested(tmp_path, [entry], [policy], objects, exception=exception, patched=changed) == 1
    broken = {**exception, "spec": {**exception["spec"], "exceptions": {}}}
    assert _tested(tmp_path, [entry], [policy], objects, exception=broken, patched=changed) == 5

    # What a policy that is not scored finds is a warning.
    checks["metadata"]["annotations"] = {"policies.kyverno.io/scored": "false"}
    assert _tested(tmp_path, [{**held, "result": "warn"}], [checks], objects) == 0


def test_one_policy_is_asked_about_what_the_one_before_it_left(tmp_path: Path) -> None:
    second = _policy({"patchStrategicMerge": {"metadata": {"labels": {"(q)": "v", "seen": "yes"}}}})
    second["metadata"]["name"] = "p2"
    first = _policy({"patchStrategicMerge": {"metadata": {"labels": {"q": "v"}}}})
    entry = {"policy": "p2", "rule": "r0", "kind": "Pod", "resources": ["o"], "result": "pass"}
    assert _tested(tmp_path, [entry], [first, second], [_pod()]) == 0
    assert _tested(tmp_path, [entry], [second, first], [_pod()]) == 1
