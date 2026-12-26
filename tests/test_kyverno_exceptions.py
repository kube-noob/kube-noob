"""Kyverno's PolicyExceptions in the policies that legacy rules are compiled to (G660).

The records are what Kyverno 1.19.2's own command line said of made-up rules with an exception each:
``tests/data/kyverno_cli_exceptions.json`` for validate rules (``scripts/kyverno_parity.py --record-exceptions``) and
``tests/data/kyverno_cli_mutation_exceptions.json`` for mutate rules (``scripts/kyverno_mutate_parity.py --record``)."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, mutating, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_exceptions as kexc
from kube_noob import kyverno_mutate as km

Obj = dict[str, Any]
DATA = Path(__file__).parent / "data"
RECORD = json.loads((DATA / "kyverno_cli_exceptions.json").read_text(encoding="utf-8"))
MUTATIONS = json.loads((DATA / "kyverno_cli_mutation_exceptions.json").read_text(encoding="utf-8"))
PODS = {"any": [{"resources": {"kinds": ["Pod"]}}]}


def _policy(*rules: Obj, name: str = "p", kind: str = "ClusterPolicy", **meta: Any) -> Obj:
    spec = {"validationFailureAction": "Enforce", "background": False, "rules": list(rules)}
    return {"apiVersion": "kyverno.io/v1", "kind": kind, "metadata": {"name": name, **meta}, "spec": spec}


def _exception(match: Obj | None = None, rules: tuple[str, ...] = ("r",), policy: str = "p", **spec: Any) -> Obj:
    spec = {"exceptions": [{"policyName": policy, "ruleNames": list(rules)}], "match": match or PODS, **spec}
    meta = {"name": "e", "namespace": "sec"}
    return {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": meta, "spec": spec}


def _pod(name: str = "o", labels: Obj | None = None, **spec: Any) -> Obj:
    meta = {"name": name, "namespace": "default", **({"labels": labels} if labels else {})}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": {"containers": [{"name": "c"}], **spec}}


NO_HOST: Obj = {"name": "r", "match": PODS, "validate": {"message": "no", "pattern": {"spec": {"=(hostPID)": False}}}}
LABEL: Obj = {"name": "r", "match": PODS, "mutate": {"patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}}}


def _says(rule: Obj, exception: Obj, o: Obj, **more: Any) -> str:
    c = kc.compile_policy(_policy(rule), exceptions=[exception], **more)[0]
    assert c.objects, c.refused
    return kc.status(c, vap.Request(o))[0]


def _left(policy: Obj, exception: Obj, o: Obj) -> mutating.Result:
    made = km.compile_policy(policy, exceptions=[exception])
    assert made.objects, [c.refused for c in made.rules]
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "labels": {}}}
    return mutating.mutate(made.objects[0], made.objects[1:], vap.Request(o, namespace=space))


# -- held to Kyverno's own command line --------------------------------------------------------------------------------


def test_what_kyverno_fails_although_there_is_an_exception_is_never_let_through() -> None:
    assert RECORD["kyverno"].startswith("1.19.")
    same = refused_more = excepted = 0
    for round_ in RECORD["rounds"]:
        for made in round_["rules"]:
            rule = {"name": made["rule"], "match": {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]},
                    **{k: made[k] for k in ("context", "preconditions", "validate") if k in made}}  # fmt: skip
            exception = _exception(rules=tuple(made["ruleNames"]))
            exception["spec"].update(made["exception"])
            c = kc.compile_policy(_policy(rule), cli=True, exceptions=[exception])[0]
            if not c.objects:
                continue
            for n, (fields, theirs) in enumerate(zip(round_["objects"], made["kyverno"], strict=True)):
                about = {"name": f"o{n}", "namespace": "default", **fields.get("metadata", {})}
                o = {"apiVersion": "kn.test/v1", "kind": "Probe", **fields, "metadata": about}
                mine, why = kc.status(c, vap.Request(o))
                if mine == theirs:
                    same += 1
                    excepted += theirs == "skip"
                    continue
                assert mine in {"fail", "error"} and "cannot tell" in why, (made, o, theirs, mine, why)
                refused_more += 1
    assert same > 1200 and excepted > 240 and refused_more < 140, (same, excepted, refused_more)


def test_a_mutate_rule_leaves_the_object_kyverno_left_where_there_is_an_exception() -> None:
    assert MUTATIONS["kyverno"] == "1.19.2"
    same = changed = kept = refused = 0
    for case in MUTATIONS["cases"]:
        made = km.compile_policy(case["policy"], cli=True, exceptions=case["exceptions"])
        without = km.compile_policy(case["policy"], cli=True)
        for o, theirs in case["answers"]:
            space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "labels": {}}}
            asked = vap.Request(o, namespace=space, user={"username": "", "groups": []})
            got = mutating.mutate(made.objects[0], made.objects[1:], asked)
            if got.outcome == "refused":
                # Where it is not Kyverno's own error it is refused on purpose: never the other way.
                assert theirs == "error" or "has an error here" not in "; ".join(got.why), (case["policy"], o)
                refused += 1
                continue
            assert theirs != "error" and mutating._same(got.object, theirs), (case["policy"], o, got.object)
            same += 1
            changed += got.outcome == "mutated"
            other = mutating.mutate(without.objects[0], without.objects[1:], asked)
            kept += got.outcome == "unchanged" and other.outcome != "unchanged"
    assert same > 150 and changed > 30 and kept > 20 and refused < 60, (same, changed, kept, refused)


# -- what an exception is for ------------------------------------------------------------------------------------------


def test_a_rule_is_not_asked_where_its_exception_applies() -> None:
    match = {"any": [{"resources": {"kinds": ["Pod"], "names": ["tool*"]}}]}
    assert _says(NO_HOST, _exception(match), _pod("tool-1", hostPID=True)) == "skip"
    assert _says(NO_HOST, _exception(match), _pod("other", hostPID=True)) == "fail"
    assert _left(_policy(LABEL), _exception(match), _pod("tool-1")).outcome == "unchanged"
    assert _left(_policy(LABEL), _exception(match), _pod("other")).outcome == "mutated"


@pytest.mark.parametrize(
    ("policy", "rules", "applies"),
    [("p", ("r",), True), ("p", ("r*",), True), ("p", ("other", "?"), True), ("p", ("R",), False), ("q", ("r",), False),
     ("default/p", ("r",), False), ("*", ("r",), False)],
)  # fmt: skip
def test_an_exception_names_the_policy_as_it_is_called_and_the_rule_by_a_wildcard(
    policy: str, rules: tuple[str, ...], applies: bool
) -> None:
    said = _says(NO_HOST, _exception(rules=rules, policy=policy), _pod(hostPID=True))
    assert said == ("skip" if applies else "fail")


def test_the_policy_of_a_namespace_is_named_with_it() -> None:
    policy = _policy(NO_HOST, kind="Policy", namespace="default")
    for name, said in (("default/p", "skip"), ("p", "fail"), ("other/p", "fail")):
        c = kc.compile_policy(policy, exceptions=[_exception(policy=name)])[0]
        assert kc.status(c, vap.Request(_pod(hostPID=True)))[0] == said


def test_a_rule_written_for_a_controller_is_excepted_by_its_own_name_only() -> None:
    deployment = {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d", "namespace": "default"},
        "spec": {"template": {"spec": {"hostPID": True, "containers": []}}},
    }  # fmt: skip
    kinds = {"any": [{"resources": {"kinds": ["Pod", "Deployment"]}}]}
    for rules, said in ((("r",), "fail"), (("r", "autogen-r"), "skip")):
        made = kc.compile_policy(_policy(NO_HOST), exceptions=[_exception(kinds, rules)])
        c = next(c for c in made if c.rule == "autogen-r")
        assert kc.status(c, vap.Request(deployment))[0] == said
    notes = kexc.reach([_exception(kinds)], [_policy(NO_HOST)])
    assert len(notes) == 1 and "is not for autogen-cronjob-r, autogen-r of p" in notes[0]
    assert kexc.reach([_exception(kinds, ("*",))], [_policy(NO_HOST)]) == []


def test_an_exception_that_names_nothing_there_is_told() -> None:
    assert "the policy q, which is not among the files" in kexc.reach([_exception(policy="q")], [_policy(NO_HOST)])[0]
    assert "the rule x of p, which has none of that name" in kexc.reach([_exception(rules=("x",))], [_policy(LABEL)])[0]


# -- its conditions, and the order Kyverno looks at things in ----------------------------------------------------------


def test_an_error_in_the_conditions_of_an_exception_means_that_it_does_not_apply() -> None:
    conditions = {"all": [{"key": "{{ request.object.metadata.labels.team }}", "operator": "Equals", "value": "sre"}]}
    exception = _exception(conditions=conditions)
    assert _says(NO_HOST, exception, _pod(labels={"team": "sre"}, hostPID=True)) == "skip"
    assert _says(NO_HOST, exception, _pod(labels={"team": "dev"}, hostPID=True)) == "fail"
    assert _says(NO_HOST, exception, _pod(hostPID=True)) == "fail"  # no such label: an error, and no exception
    assert _left(_policy(LABEL), exception, _pod()).outcome == "mutated"


def test_an_error_of_the_rules_preconditions_is_one_with_an_exception_too() -> None:
    pre = {"all": [{"key": "{{ request.object.metadata.labels.team }}", "operator": "Equals", "value": "sre"}]}
    assert _says({**NO_HOST, "preconditions": pre}, _exception(), _pod()) == "error"
    assert _says({**NO_HOST, "preconditions": pre}, _exception(), _pod(labels={"team": "sre"}, hostPID=True)) == "skip"
    assert _left(_policy({**LABEL, "preconditions": pre}), _exception(), _pod()).outcome == "refused"


def test_an_exception_comes_before_an_error_of_the_rule_itself() -> None:
    patch = {"metadata": {"labels": {"a": "{{ request.object.metadata.labels.none }}"}}}
    rule = {**LABEL, "mutate": {"patchStrategicMerge": patch}}
    assert _left(_policy(rule), _exception(), _pod()).outcome == "unchanged"
    deny = {"message": "no", "deny": {"conditions": {"all": [{"key": "{{ request.object.none }}",
                                                              "operator": "Equals", "value": "x"}]}}}  # fmt: skip
    assert _says({**NO_HOST, "validate": deny}, _exception(), _pod()) == "skip"


def test_an_empty_any_of_an_exception_holds_and_one_of_a_rule_does_not() -> None:
    """Seen in Kyverno's command line: the conditions of an exception ask whether there is an ``any`` to meet, and
    the preconditions of a rule whether the word is there."""
    met = [{"key": "{{ request.operation }}", "operator": "Equals", "value": "CREATE"}]
    assert _says(NO_HOST, _exception(conditions={"any": [], "all": met}), _pod(hostPID=True)) == "skip"


# -- what is refused ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "why"),
    [
        ({"match": {"resources": {"kinds": ["Pod"]}}}, "spec.match.resources is a field Kyverno does not know"),
        ({"match": {"any": [{"subjects": [{"kind": "User", "name": "u"}]}]}}, "says nothing of background: false"),
        ({"conditions": [{"key": "a", "operator": "Equals", "value": "a"}]}, "spec.conditions is a list, where a map"),
        ({"conditions": {"all": [{"key": "a", "operator": "In", "value": ["a"]}]}}, "operator is 'In', which is none"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"], "names": "a*"}}]}}, "names is a text, where a list"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"], "name": "a", "names": ["a"]}}]}}, "both name and names"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"]}, "clusterRoles": ["admin"]}]}, "background": False},
         "a match on roles or clusterRoles"),
        ({"exceptions": [{"policyName": "p", "ruleNames": "r"}]}, "ruleNames is a text, where a list is wanted"),
        ({"exceptions": {"policyName": "p", "ruleNames": ["r"]}}, "spec.exceptions is a map, where a list is wanted"),
        ({"reason": "x"}, "spec.reason is a field Kyverno does not know"),
        ({"conditions": {"all": [{"key": "{{ time_now_utc() }}", "operator": "Equals", "value": "a"}]}},
         "whose conditions have"),
    ],
)  # fmt: skip
def test_an_exception_that_is_not_followed_leaves_the_rule_out_and_not_the_exception(spec: Obj, why: str) -> None:
    exception = _exception()
    exception["spec"].update(spec)
    c = kc.compile_policy(_policy(NO_HOST), exceptions=[exception])[0]
    assert not c.objects and "the exception sec/e" in c.refused and why in c.refused
    m = km.compile_policy(_policy(LABEL), exceptions=[exception]).rules[0]
    assert not m.expressions and "the exception sec/e" in m.refused and why in m.refused


def test_a_mutate_rule_whose_exception_matches_by_what_an_earlier_rule_changes_is_refused() -> None:
    """Kyverno holds the match of an exception to the object as it was sent, and its conditions to the object as the
    rules before left it. An admission policy has only the second."""
    second = {**LABEL, "name": "s", "mutate": {"patchStrategicMerge": {"metadata": {"annotations": {"x": "y"}}}}}
    policy = _policy(LABEL, second)
    by_label = _exception({"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": {"a": "b"}}}}]}, ("s",))
    made = km.compile_policy(policy, exceptions=[by_label])
    assert made.rules[0].expressions and "as it was sent" in made.rules[1].refused
    by_name = _exception({"any": [{"resources": {"kinds": ["Pod"], "names": ["o"]}}]}, ("s",))
    assert _left(policy, by_name, _pod()).object["metadata"] == {"name": "o", "namespace": "default",
                                                                "labels": {"a": "b"}}  # fmt: skip
    asks = [{"key": "{{ request.object.metadata.labels.a || '' }}", "operator": "Equals", "value": "b"}]
    left = _left(policy, _exception(rules=("s",), conditions={"all": asks}), _pod())
    assert "annotations" not in left.object["metadata"]


def test_an_exception_holds_for_the_object_that_sets_a_rule_with_targets_off() -> None:
    rule = {
        "name": "r", "match": {"any": [{"resources": {"kinds": ["ConfigMap"]}}]},
        "mutate": {"targets": [{"apiVersion": "v1", "kind": "Pod", "name": "o", "namespace": "default"}],
                   "patchStrategicMerge": {"metadata": {"labels": {"a": "b"}}}},
    }  # fmt: skip
    names = _exception({"any": [{"resources": {"kinds": ["ConfigMap"], "names": ["quiet"]}}]})
    rules = km.compile_existing(_policy(rule), exceptions=[names])
    trigger = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "loud", "namespace": "default"}}
    assert [r["outcome"] for r in km.existing(rules, trigger, [_pod()])] == ["mutated"]
    trigger["metadata"]["name"] = "quiet"
    assert km.existing(rules, trigger, [_pod()]) == []


# -- the commands ------------------------------------------------------------------------------------------------------


def _files(tmp_path: Path, **docs: list[Obj]) -> dict[str, str]:
    out = {}
    for name, some in docs.items():
        path = tmp_path / f"{name}.yaml"
        path.write_text(yaml.safe_dump_all(some), encoding="utf-8")
        out[name] = str(path)
    return out


def test_an_exception_among_the_policies_is_named_and_not_used(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _files(tmp_path, policy=[_policy(NO_HOST), _exception()], exception=[_exception()], pod=[_pod(hostPID=True)])
    assert cli.main(["policy", "admit", "-p", f["policy"], "-f", f["pod"]]) == 1
    assert "PolicyException sec/e is among the policies and is not used" in capsys.readouterr().out
    assert cli.main(["policy", "admit", "-p", f["policy"], "-f", f["pod"], "--exception", f["exception"]]) == 0
    out = capsys.readouterr().out
    assert "allowed: Pod/o" in out and "is not used" not in out
    assert "they are still asked" in out  # autogen-r is not named by the exception


def test_compile_writes_the_exceptions_a_policy_was_made_with(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other = {**_exception(rules=("*",), policy="m"), "metadata": {"name": "f"}}
    policies = [_policy(NO_HOST), _policy(LABEL, name="m")]
    f = _files(tmp_path, policy=policies, exception=[_exception(rules=("*",)), other])
    assert cli.main(["policy", "compile", "-f", f["policy"], "--exception", f["exception"], "--format", "json"]) == 0
    objects = json.loads(capsys.readouterr().out)["objects"]
    held = {o["metadata"]["name"]: o["metadata"]["annotations"].get("kube-noob.com/exceptions") for o in objects}
    assert held["m.mutate"] == "f" and held["p.r"] == held["p.autogen-r"] == "sec/e"


def test_mutate_follows_an_exception(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = _files(tmp_path, policy=[_policy(LABEL)], exception=[_exception()], pod=[_pod()])
    args = ["policy", "mutate", "-p", f["policy"], "-f", f["pod"], "--format", "json"]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["objects"][0]["outcome"] == "mutated"
    assert cli.main([*args, "--exception", f["exception"]]) == 0
    assert json.loads(capsys.readouterr().out)["objects"][0]["outcome"] == "unchanged"


def test_a_file_without_an_exception_for_legacy_policies_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other = {**_exception(), "apiVersion": "policies.kyverno.io/v1beta1"}
    f = _files(tmp_path, policy=[_policy(NO_HOST)], other=[other], none=[_pod()])
    for name, said in (("other", "a PolicyException of policies.kyverno.io/v1beta1"), ("none", "no PolicyException")):
        assert cli.main(["policy", "compile", "-f", f["policy"], "--exception", f[name]]) == 2
        assert said in capsys.readouterr().err


def test_a_kyverno_test_brings_its_exceptions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    results = [{"policy": p, "rule": "r", "kind": "Pod", "resources": ["o"], "result": "skip"} for p in ("p", "m")]
    test = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": {"name": "t"},
            "policies": ["policy.yaml"], "resources": ["pod.yaml"], "exceptions": ["exception.yaml"],
            "results": results}  # fmt: skip
    _files(tmp_path, policy=[_policy(NO_HOST), _policy(LABEL, name="m")], pod=[_pod(hostPID=True)],
           exception=[_exception(), _exception(policy="m")])  # fmt: skip
    (tmp_path / "kyverno-test.yaml").write_text(yaml.safe_dump(test), encoding="utf-8")
    assert cli.main(["policy", "test", "-f", str(tmp_path)]) == 0
    assert "2 expected results met, 0 differ, 0 not determined" in capsys.readouterr().out
    test.pop("exceptions")
    (tmp_path / "kyverno-test.yaml").write_text(yaml.safe_dump(test), encoding="utf-8")
    assert cli.main(["policy", "test", "-f", str(tmp_path)]) == 1


# -- an exception for some controls of a podSecurity rule --------------------------------------------------------------

STANDARD: Obj = {"name": "r", "match": PODS, "validate": {"podSecurity": {"level": "baseline", "version": "latest"}}}
PORTS = [{"controlName": "Host Ports", "images": ["*"]}]


def _ported(name: str = "o", labels: Obj | None = None, **spec: Any) -> Obj:
    return _pod(name, labels, containers=[{"name": "c", "image": "x", "ports": [{"hostPort": 80}]}], **spec)


def test_an_exception_leaves_out_the_controls_it_names_and_no_others() -> None:
    """As Kyverno's own test `exceptions-3` has it: a pod that breaks nothing else is skipped, any other still fails."""
    exception = _exception(podSecurity=PORTS)
    assert _says(STANDARD, exception, _ported()) == "skip"
    assert _says(STANDARD, exception, _ported(hostPID=True)) == "fail"
    assert _says(STANDARD, exception, _pod()) == "pass"  # nothing to leave out: the rule passes, and is not skipped
    whole = _exception()
    assert _says(STANDARD, whole, _pod()) == "skip"
    both = kc.compile_policy(_policy(STANDARD), exceptions=[whole, exception])[0]
    assert kc.status(both, vap.Request(_ported(hostPID=True)))[0] == "skip"
    two = [exception, {**copy.deepcopy(exception), "metadata": {"name": "f"}}]
    assert "two exceptions that each leave some controls out" in _refused(STANDARD, two)
    assert "without images" in _refused(STANDARD, [_exception(podSecurity=[{"controlName": "Host Ports"}])])


def _refused(rule: Obj, exceptions: list[Obj]) -> str:
    c = kc.compile_policy(_policy(rule), exceptions=exceptions)[0]
    assert not c.objects
    return c.refused


def test_a_pod_security_rule_asks_its_exceptions_about_the_object_as_it_was_and_no_other_rule_does() -> None:
    """Kyverno lets an update through where the object broke the rule before it too. A podSecurity rule reads its
    exceptions for the old object as well, so one that was excepted had not broken it (``validate_pss.go``)."""
    by_label = {"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": {"team": "sre"}}}}]}
    excepted, plain = {"team": "sre"}, {"team": "dev"}
    for rule, spec, said in ((STANDARD, {}, "denied"), (STANDARD, {"podSecurity": PORTS}, "denied"),
                             (NO_HOST, {}, "allowed")):  # fmt: skip
        make = _ported if rule is STANDARD else lambda name, labels: _pod(name, labels, hostPID=True)
        c = kc.compile_policy(_policy(rule), exceptions=[_exception(by_label, **spec)])[0]
        update = vap.Request(make("o", plain), old=make("o", excepted), operation="UPDATE")
        assert vap.decide(c.objects[0], c.objects[1:], update).outcome == said, spec
        same = vap.Request(make("o", plain), old=make("o", plain), operation="UPDATE")
        assert vap.decide(c.objects[0], c.objects[1:], same).outcome == "allowed"
        back = vap.Request(make("o", excepted), old=make("o", plain), operation="UPDATE")
        assert vap.decide(c.objects[0], c.objects[1:], back).outcome == "allowed"


# -- found by a review that asked Kyverno's command line about shapes the made-up rounds never made --------------------


def test_what_kyverno_reads_of_a_rules_match_and_not_of_an_exceptions() -> None:
    """``checkResourceDescription`` has no operations, and it passes a Namespace whatever its selector says. A rule
    with such a selector is for no Namespace at all."""
    update = {"any": [{"resources": {"kinds": ["Pod"], "operations": ["UPDATE"]}}]}
    assert _says(NO_HOST, _exception(update), _pod(hostPID=True)) == "skip"
    assert _left(_policy(LABEL), _exception(update), _pod()).outcome == "unchanged"
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "n"}}
    about = {"any": [{"resources": {"kinds": ["Namespace"]}}]}
    chosen = {"any": [{"resources": {"kinds": ["Namespace"], "namespaceSelector": {"matchLabels": {"team": "x"}}}}]}
    owner: Obj = {"name": "r", "match": about, "validate": {"message": "no", "pattern": {
        "metadata": {"labels": {"o": "*"}}}}}  # fmt: skip
    assert _says(owner, _exception(PODS), space) == "fail" and _says(owner, _exception(chosen), space) == "skip"
    assert _left(_policy({**LABEL, "match": about}), _exception(chosen), space).outcome == "unchanged"
    assert _says({**owner, "match": chosen}, _exception(PODS), space) == "not matched"


def test_an_exception_that_reads_the_images_has_them_whatever_the_rule_is_made_of() -> None:
    asks = {"all": [{"key": "{{ images.containers.c.registry }}", "operator": "Equals", "value": "ghcr.io"}]}
    pods = {"name": "r", "match": PODS}
    pattern = {"message": "no", "pattern": {"spec": {"=(hostPID)": False}}}
    cel = {"cel": {"expressions": [{"expression": "!has(object.spec.hostPID)", "message": "no"}]}}
    some = {"message": "no", "anyPattern": [{"spec": {"=(hostPID)": False}}]}
    for validate in (pattern, some, cel):
        for image, said in (("ghcr.io/a", "skip"), ("nginx", "fail")):
            o = _pod(hostPID=True, containers=[{"name": "c", "image": image}])
            assert _says({**pods, "validate": validate}, _exception(conditions=asks), o) == said, (validate, image)
        c = kc.compile_policy(_policy({**pods, "validate": validate}), exceptions=[_exception(conditions=asks)])[0]
        names = [v["name"] for v in c.objects[0]["spec"]["variables"]]
        assert names[0] == "images" and names.count("images") == 1
        assert any(re.search(r"\bdocker\.io\b", n) for n in c.notes)


@pytest.mark.parametrize(
    ("containers", "theirs"),
    [([{"name": "c", "image": "nginx"}], "excepted"), ([{"name": "c"}], "excepted"),
     ([{"name": "", "image": "nginx"}], "excepted"), ([{"name": "c"}, "x"], "excepted"), (None, "excepted"),
     ([{"name": "c", "image": "nginx"}, {"a": "x"}], "error"), ([{"image": "nginx"}], "error"),
     ([{"name": 3}], "error"), ("x", "error")],
)  # fmt: skip
def test_no_image_is_known_of_an_object_with_a_container_that_has_no_name(containers: Any, theirs: str) -> None:
    """Asked of Kyverno 1.19.2: it stops at such a container, so the question about the images of *another* list of the
    same object is an error, also under ``||``, and the exception that asks it does not apply."""
    asks = {"all": [{"key": "{{ images.initContainers.a.tag || '' }}", "operator": "NotEquals", "value": "latest"}]}
    o = _pod(hostPID=True, containers=containers)
    assert _says(NO_HOST, _exception(), o) == "skip"  # as long as the exception asks nothing about images
    said = _says(NO_HOST, _exception(conditions=asks), o)
    assert (said == "skip") is (theirs == "excepted"), said
    left = _left(_policy(LABEL), _exception(conditions=asks), o)
    assert left.outcome == ("unchanged" if theirs == "excepted" else "refused"), left
    rule = {**NO_HOST, "validate": {"message": "no", "deny": {"conditions": {"any": [
        {"key": "{{ images.initContainers.a.tag || '' }}", "operator": "Equals", "value": "latest"}]}}}}  # fmt: skip
    asked = vap.Request(o)
    word = kc.status(kc.compile_policy(_policy(rule))[0], asked)[0]
    assert (word == "pass") is (theirs == "excepted"), word


def test_an_exception_that_reads_the_images_an_earlier_rule_wrote_leaves_the_rule_out() -> None:
    """Kyverno has the images as they were sent. Read as they are by then, the exception would be for every pod."""
    image = {"spec": {"containers": [{"(name)": "{{ element.name }}", "image": "my.reg/{{ element.image }}"}]}}
    each = {"list": "request.object.spec.containers", "patchStrategicMerge": image}
    rewrite = {"name": "registry", "match": PODS, "mutate": {"foreach": [each]}}
    asks = {"all": [{"key": "{{ images.containers.c.registry }}", "operator": "Equals", "value": "my.reg"}]}
    guard = {**LABEL, "mutate": {"patchStrategicMerge": {"spec": {"hostNetwork": False}}}}
    first, second = km.compile_policy(_policy(rewrite, guard), exceptions=[_exception(conditions=asks)]).rules[:2]
    assert first.expressions and "images after a rule that changes them" in second.refused
    alone = km.compile_policy(_policy(guard), exceptions=[_exception(conditions=asks)])
    assert alone.rules[0].expressions


def test_a_file_of_another_shape_is_no_exception_and_the_command_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for name, held in (("p", _policy(NO_HOST, LABEL)), ("o", _pod(hostPID=True))):
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump(held))
    p, o, e = (str(tmp_path / f"{n}.yaml") for n in "poe")
    broken = [
        ({"match": {"any": [{"resources": {"kinds": ["Pod"], "names": "a*"}}]}}, "names is a text, where a list"),
        ({"exceptions": [{"policyName": "p", "ruleNames": "r"}]}, "ruleNames is a text, where a list is wanted"),
        ({"exceptions": {"policyName": "p", "ruleNames": ["r"]}}, "spec.exceptions is a map, where a list"),
        ({"match": 3}, "spec.match is a whole number, where a map is wanted"),
    ]
    for spec, why in broken:
        exception = _exception()
        exception["spec"].update(spec)
        Path(e).write_text(yaml.safe_dump(exception))
        for command in (["compile", "-f", p], ["admit", "-p", p, "-f", o], ["mutate", "-p", p, "-f", o]):
            assert cli.main(["policy", *command, "--exception", e]) == 2
            assert why in capsys.readouterr().err


def test_an_object_whose_rule_an_exception_kept_from_being_compiled_is_not_called_allowed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    admins = {"any": [{"resources": {"kinds": ["Pod"], "names": ["zzz"]}, "clusterRoles": ["admin"]}]}
    named = {**NO_HOST, "name": "other", "validate": {"message": "no", "pattern": {"metadata": {"name": "?*"}}}}
    held = {"p": _policy(NO_HOST, named), "o": _pod(hostPID=True), "e": _exception(admins, background=False)}
    for name, one in held.items():
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump(one))
    p, o, e = (str(tmp_path / f"{n}.yaml") for n in "poe")
    assert cli.main(["policy", "admit", "-p", p, "-f", o, "--exception", e]) == 5
    said = capsys.readouterr().out
    assert "undetermined: Pod/o" in said and "the exception sec/e: a match on roles or clusterRoles" in said
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(_policy(NO_HOST)))
    assert cli.main(["policy", "admit", "-p", p, "-f", o, "--exception", e]) == 5  # also where it is the only rule
    assert "undetermined: Pod/o" in capsys.readouterr().out
    assert cli.main(["policy", "admit", "-p", p, "-f", o]) == 1
