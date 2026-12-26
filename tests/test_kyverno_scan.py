"""Kyverno's validate rules over objects that are there already, and the PolicyReports of them (G662).

``tests/data/kyverno_scan_answers.json`` is what Kyverno 1.19.2's command line said of made-up rules: with conditions,
loops, contexts and exceptions; with ConfigMaps (``kyverno test``, which can be given what a cluster holds); and with
calls of an API server (``kyverno apply --cluster``). ``scripts/kyverno_scan_parity.py --record`` writes it and asks
Kyverno again."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import kyverno_generate as kg
from kube_noob import kyverno_scan as ks
from kube_noob import kyverno_vars as kv
from kube_noob.cli import main

Obj = dict[str, Any]
RECORD = json.loads((Path(__file__).parent / "data" / "kyverno_scan_answers.json").read_text(encoding="utf-8"))


def _policy(validate: Obj, kind: str = "Ingress", name: str = "p", **more: Any) -> Obj:
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": [kind]}}]}, "validate": validate, **more}
    notes = {"pod-policies.kyverno.io/autogen-controllers": "none"}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name, "annotations": notes},
            "spec": {"rules": [rule]}}  # fmt: skip


def _ingress(name: str, *hosts: str, namespace: str = "default", **labels: str) -> Obj:
    meta: Obj = {"name": name, "namespace": namespace, **({"labels": labels} if labels else {})}
    return {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": meta,
            "spec": {"rules": [{"host": h} for h in hosts]}}  # fmt: skip


def _deny(key: str, operator: str, value: Any) -> Obj:
    return {"message": "no", "deny": {"conditions": {"any": [{"key": key, "operator": operator, "value": value}]}}}


def _call(path: str, **more: Any) -> Obj:
    return {"name": "found", "apiCall": {"urlPath": path, **more}}


def _words(policy: Obj, objects: list[Obj], **options: Any) -> dict[str, str]:
    report = ks.scan([policy], kg.FileSource(objects), ks.Options(**options))
    return {str(r.object["metadata"]["name"]): r.word for r in report["results"]}


# -- held to Kyverno's own command line --------------------------------------------------------------------------------


@pytest.mark.parametrize("what", ["by hand", "ConfigMaps", "lookups"])
def test_a_rule_worked_out_here_says_what_kyverno_said(what: str) -> None:
    assert RECORD["kyverno"].startswith("1.19.")
    seen: Counter[str] = Counter()
    unsettled = 0
    for round_ in (r for r in RECORD["rounds"] if r["what"] == what):
        source = kg.FileSource(round_["objects"])
        options = ks.Options(complete=what != "by hand", cli=True, exceptions=tuple(round_["exceptions"]))
        for made in round_["rules"]:
            policy = made["policy"]
            rule = policy["spec"]["rules"][0]
            kind = rule["match"]["any"][0]["resources"]["kinds"][0].rpartition("/")[2]
            asked = [o for o in source.objects if o["kind"] == kind
                     and (what == "by hand" or o["metadata"]["namespace"].startswith("scan-"))]  # fmt: skip
            assert len(asked) == len(made["answers"])
            for o, theirs in zip(asked, made["answers"], strict=True):
                try:
                    got = ks.worked_out(policy, rule, o, source, options)
                except ks.Unsettled:
                    unsettled += 1
                    continue
                assert got.word == theirs, (rule, o, got)
                seen[got.word] += 1
    assert all(seen[w] >= 15 for w in ("pass", "fail", "error", "skip")), seen
    assert unsettled < sum(seen.values()) / 2


# -- lookups -----------------------------------------------------------------------------------------------------------

HOSTS = "/apis/networking.k8s.io/v1/ingresses"
UNIQUE = _policy(
    _deny("{{ request.object.spec.rules[].host }}", "AnyIn", "{{ found }}"),
    context=[_call(HOSTS, jmesPath="items[?metadata.name != '{{ request.object.metadata.name }}'].spec.rules[].host")],
)


def test_a_list_is_all_there_is_only_where_the_files_are_said_to_hold_it_all() -> None:
    objects = [_ingress("a", "one.org"), _ingress("b", "two.org"), _ingress("c", "one.org", namespace="other")]
    assert _words(UNIQUE, objects, complete=True) == {"a": "fail", "b": "pass", "c": "fail"}
    assert _words(UNIQUE, objects) == dict.fromkeys("abc", "undetermined")
    report = ks.scan([UNIQUE], kg.FileSource(objects), ks.Options())
    assert "--complete" in report["results"][0].message and ks.exit_code(report) == 5
    assert ks.exit_code(ks.scan([UNIQUE], kg.FileSource(objects), ks.Options(complete=True))) == 1


def test_an_object_that_is_looked_up_by_name_is_answered_where_it_is_there() -> None:
    context = [_call("/apis/networking.k8s.io/v1/namespaces/{{ request.namespace }}/ingresses/main",
                     jmesPath="metadata.labels.tier")]  # fmt: skip
    policy = _policy(_deny("{{ found }}", "NotEquals", "gold"), "ConfigMap", context=context)

    def config(space: str) -> Obj:
        return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": space, "namespace": space}}

    objects = [config("a"), config("b"), config("c"), _ingress("main", namespace="a", tier="gold"),
               _ingress("main", namespace="b", tier="tin")]  # fmt: skip
    # What is not among the files may be in the cluster, unless they are said to be all of it: then it is an error.
    assert _words(policy, objects) == {"a": "pass", "b": "fail", "c": "undetermined"}
    assert _words(policy, objects, complete=True) == {"a": "pass", "b": "fail", "c": "error"}


def test_a_label_selector_of_a_call_is_read_as_the_api_server_reads_it() -> None:
    objects = [_ingress("a", "x", app="web", tier="one"), _ingress("b", "x", app="web"), _ingress("c", "x")]
    for selector, count in (("app=web", 2), ("app%3D%3Dweb,tier", 1), ("!app", 1), ("app!=web", 1),
                            ("tier%20in%20(one,two)", 1), ("tier%20notin%20(one)", 2)):  # fmt: skip
        context = [_call(f"{HOSTS}?labelSelector={selector}", jmesPath="items | length(@)")]
        policy = _policy(_deny("{{ found }}", "NotEquals", count), context=context)
        assert _words(policy, objects, complete=True) == dict.fromkeys("abc", "pass"), selector


def test_a_label_is_held_to_a_whole_number_as_the_api_server_does_it() -> None:
    """Asked of a Kubernetes 1.35 API server: a value that is no whole number is neither greater nor less."""
    for value, over, under in (("2", 1, 0), ("1", 0, 0), ("0", 0, 1), ("01", 0, 0), ("x", 0, 0), ("", 0, 0)):
        for selector, wanted in (("tier>1", over), ("tier < 1", under)):
            pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "a", "namespace": "default",
                                                                  "labels": {"tier": value}}}  # fmt: skip
            call = _call(f"/api/v1/namespaces/default/pods?labelSelector={selector}", jmesPath="items | length(@)")
            policy = _policy(_deny("{{ found }}", "Equals", 1), context=[call])
            words = _words(policy, [_ingress("i", "one.org"), pod], complete=True)
            assert words == {"i": "fail" if wanted else "pass"}, (value, selector)


def test_a_policy_that_is_asked_only_when_an_object_is_made_does_not_find_the_object_itself() -> None:
    """With ``background: false`` Kyverno asks when the object is created, and then it is in no list yet."""
    count = _policy(_deny("{{ found }}", "GreaterThan", 0), context=[_call(HOSTS, jmesPath="items | length(@)")])
    assert _words(count, [_ingress("a", "x")], complete=True) == {"a": "fail"}
    count["spec"]["background"] = False
    assert _words(count, [_ingress("a", "x")], complete=True) == {"a": "pass"}


def test_an_entry_of_a_context_is_loaded_when_it_is_named_and_not_before() -> None:
    lost = _call("/apis/networking.k8s.io/v1/namespaces/nowhere/ingresses/none")
    fine = _policy(_deny("{{ request.object.metadata.name }}", "Equals", "b"), context=[lost])
    objects = [_ingress("a", "x"), _ingress("b", "x")]
    assert _words(fine, objects, complete=True) == {"a": "pass", "b": "fail"}
    named = _policy(_deny("{{ found.metadata.name }}", "Equals", "b"), context=[lost])
    assert _words(named, objects, complete=True) == dict.fromkeys("ab", "error")
    # What is said to stand in for it does so where nothing is there, and not where the path in it leads nowhere.
    stands_in = _policy(_deny("{{ found }}", "Equals", "x"), context=[{**lost, "apiCall": {
        **lost["apiCall"], "jmesPath": "metadata.name", "default": "x"}}])  # fmt: skip
    assert _words(stands_in, objects, complete=True) == dict.fromkeys("ab", "fail")
    a = "/apis/networking.k8s.io/v1/namespaces/default/ingresses/a"
    nowhere = [_call(a, jmesPath="metadata.labels.none", default="x")]
    leads_nowhere = _policy(_deny("{{ found }}", "Equals", "x"), context=nowhere)
    assert _words(leads_nowhere, objects, complete=True) == dict.fromkeys("ab", "error")


def test_a_list_of_objects_known_in_part_is_counted_filtered_and_passed_on() -> None:
    objects = [_ingress("a", "one.org"), _ingress("b", "two.org")]
    for path, key, value in (
        ("items | length(@)", "{{ found }}", 2), ("items[?metadata.name == 'a'] || `[]` | length(@)", "{{ found }}", 1),
        ("items", "{{ length(found) }}", 2), ("items[?metadata.name == 'b']", "{{ found[0].metadata.name }}", "b"),
        ("items[].spec.rules[]", "{{ found[1].host }}", "two.org"), ("items", "{{ type(found[0]) }}", "object"),
    ):  # fmt: skip
        policy = _policy(_deny(key, "Equals", value), context=[_call(HOSTS, jmesPath=path)])
        assert _words(policy, objects, complete=True) == dict.fromkeys("ab", "fail"), path
        assert set(_words(policy, objects).values()) == {"undetermined"}, path


def test_what_the_files_do_not_hold_of_an_object_is_not_made_up() -> None:
    """The API server fills in fields before it stores an object, so a whole object read from a file is not the one
    Kyverno would have."""
    path = "/apis/networking.k8s.io/v1/namespaces/default/ingresses/a"
    whole = _policy(_deny("{{ to_string(found) }}", "Equals", "x"), context=[_call(path)])
    assert _words(whole, [_ingress("a", "x")], complete=True) == {"a": "undetermined"}
    part = _policy(_deny("{{ found.metadata.name }}", "Equals", "a"), context=[_call(path)])
    assert _words(part, [_ingress("a", "x")], complete=True) == {"a": "fail"}


# -- the scan ----------------------------------------------------------------------------------------------------------


def test_a_rule_that_compiles_is_decided_by_its_admission_policy_and_says_which() -> None:
    owner = _policy({"message": "owner {{ request.object.metadata.name }}", "pattern": {
        "metadata": {"labels": {"owner": "?*"}}}})  # fmt: skip
    report = ks.scan([owner, UNIQUE], kg.FileSource([_ingress("a", "x"), _ingress("b", "y", owner="me")]),
                     ks.Options(complete=True))  # fmt: skip
    assert [r["decidedBy"] for r in report["rules"]] == ["admission policy", "expressions"]
    by_rule = {(r.object["metadata"]["name"], r.worked_out): r for r in report["results"]}
    assert by_rule["a", False].word == "fail" and by_rule["a", False].message == "owner a"
    assert by_rule["b", False].word == "pass" and by_rule["b", True].word == "pass"


def test_every_rule_has_a_row_also_the_one_that_looked_at_nothing_and_the_one_that_cannot_be_asked() -> None:
    idle = _policy({"message": "no", "pattern": {"data": "?*"}}, "Secret", name="idle")
    signed = _policy({}, name="signed")
    signed["spec"]["rules"] = [{"name": "s", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                                "verifyImages": [{"imageReferences": ["*"]}]}]  # fmt: skip
    placeless = {**_policy({"message": "no", "pattern": {"spec": "?*"}}, name="q"), "kind": "Policy"}
    report = ks.scan([idle, signed, placeless], kg.FileSource([_ingress("a", "x")]))
    assert report["summary"]["rulesWithoutAnObject"] == 1 and report["summary"]["rulesNotRead"] == 2
    said = " ".join(report["unread"])
    assert "policy verify-images" in said and "a Policy without a namespace" in said
    assert not report["results"] and ks.exit_code(report) == 5


def test_a_policy_of_a_namespace_is_asked_about_what_is_in_it() -> None:
    policy = _policy({"message": "no", "pattern": {"metadata": {"labels": {"owner": "?*"}}}})
    policy["kind"], policy["metadata"]["namespace"] = "Policy", "a"
    objects = [_ingress("here", "x", namespace="a"), _ingress("there", "x", namespace="b")]
    assert _words(policy, objects) == {"here": "fail"}
    assert _words(_policy(policy["spec"]["rules"][0]["validate"]), objects, skip_namespaces=("a",)) == {"there": "fail"}


def test_an_exception_takes_an_object_out_of_a_rule_worked_out_here_too() -> None:
    about = {"any": [{"resources": {"kinds": ["Ingress"], "names": ["a"], "operations": ["UPDATE"]}}]}
    exception = {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "e", "namespace": "n"},
                 "spec": {"match": about, "exceptions": [{"policyName": "p", "ruleNames": ["r"]}]}}  # fmt: skip
    objects = [_ingress("a", "one.org"), _ingress("b", "one.org")]
    assert _words(UNIQUE, objects, complete=True, exceptions=(exception,)) == {"a": "skip", "b": "fail"}
    exception["spec"]["exceptions"] = [{"policyName": "p", "ruleNames": "r"}]
    assert _words(UNIQUE, objects, complete=True, exceptions=(exception,)) == dict.fromkeys("ab", "undetermined")


def test_a_number_that_kyverno_holds_in_two_ways_is_settled_only_where_both_say_the_same() -> None:
    """As a float ``n`` is greater than 2, and as an integer it is no number to Kyverno's JMESPath."""
    o = _ingress("a", "x")
    o["spec"]["n"] = 3
    looks_up = [_call(HOSTS, jmesPath="items | length(@)")]
    for key, value, said in (("{{ request.object.spec.n }}", 3, "fail"), ("{{ found }}", 1, "fail"),
                             ("{{ request.object.spec.n > `2` && found }}", 1, "undetermined")):  # fmt: skip
        policy = _policy(_deny(key, "Equals", value), context=looks_up)
        assert _words(policy, [o], complete=True) == {"a": said}, key


# -- reports -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("api", sorted(ks.REPORT_APIS))
def test_a_report_for_each_object_says_what_was_not_determined_apart_from_an_error(api: str) -> None:
    warns = _policy({"message": "owner", "pattern": {"metadata": {"labels": {"owner": "?*"}}}}, name="owner")
    warns["metadata"]["annotations"] |= {
        "policies.kyverno.io/scored": "false", "policies.kyverno.io/severity": "high",
        "policies.kyverno.io/category": "Good manners",
    }  # fmt: skip
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "n"}}
    spaces = _policy({"message": "team", "pattern": {"metadata": {"labels": {"team": "?*"}}}}, "Namespace", name="team")
    report = ks.scan([warns, UNIQUE, spaces], kg.FileSource([_ingress("a", "x"), space]))
    wide, narrow = ks.policy_reports(report, api)
    assert (narrow["kind"], wide["kind"]) == ks.REPORT_APIS[api] and wide["apiVersion"] == api
    assert narrow["scope"] == {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "name": "a",
                               "namespace": "default"}  # fmt: skip
    assert "namespace" not in wide["metadata"] and narrow["metadata"]["namespace"] == "default"
    assert narrow["summary"] == {"pass": 0, "fail": 0, "warn": 1, "error": 1, "skip": 0}
    warned, unknown = narrow["results"]
    assert (warned["result"], warned["scored"], warned["severity"]) == ("warn", False, "high")
    assert warned["message"] == "owner"
    assert unknown["result"] == "error" and unknown["properties"] == {"kube-noob.com/result": "undetermined"}
    assert ks.policy_reports(report, api) == [wide, narrow] and "timestamp" not in warned
    assert ks.policy_reports(report, api, 7)[1]["results"][0]["timestamp"] == {"seconds": 7, "nanos": 0}


def test_the_command_says_what_failed_and_writes_the_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p, f, out = tmp_path / "p.yaml", tmp_path / "f.yaml", tmp_path / "out.yaml"
    idle = _policy({"message": "no", "pattern": {"data": "?*"}}, "Secret", name="idle")
    p.write_text(yaml.safe_dump_all([UNIQUE, idle]))
    f.write_text(yaml.safe_dump_all([_ingress("a", "one.org"), _ingress("b", "one.org"), _ingress("c", "two.org")]))
    ask = ["policy", "scan", "-p", str(p), "-f", str(f)]
    assert main([*ask, "--complete", "--report", str(out)]) == 1
    said = capsys.readouterr().out
    assert "fail: Ingress/a in default: p / r: no" in said and "1 pass, 2 fail" in said
    assert "looked at no object: idle / r" in said and "nothing is applied" in said
    assert [r["scope"]["name"] for r in yaml.safe_load_all(out.read_text())] == ["a", "b", "c"]
    assert main(ask) == 5
    assert "not determined: Ingress/a" in capsys.readouterr().out
    assert main(["--format", "json", *ask, "--complete"]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["summary"]["fail"] == 2 and {r["result"] for r in body["results"]} == {"pass", "fail"}
    f.write_text(yaml.safe_dump(_ingress("c", "two.org")))
    assert main([*ask, "--complete"]) == 0
    p.write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}}))
    assert main(ask) == 2
    assert main(["policy", "scan", "-p", str(p), "--complete"]) == 2


# -- the operators of sets and durations -------------------------------------------------------------------------------


def _holds(key: Any, operator: str, value: Any) -> bool:
    return kv.holds({"all": [{"key": key, "operator": operator, "value": value}]}, kv.read({}), "CREATE", None)


def test_a_set_operator_reads_a_range_a_wildcard_and_a_text_that_is_a_list() -> None:
    assert _holds("a", "AnyIn", ["b", "a"]) and _holds(["a", "x"], "AnyIn", ["a"]) and _holds("ab", "AnyIn", ["a*"])
    assert _holds(["a", "b"], "AllIn", ["a", "b", "c"]) and not _holds(["a", "x"], "AllIn", ["a", "b"])
    assert _holds("a", "AnyIn", '["a","b"]') and _holds(5, "AnyIn", "1-10") and not _holds(11, "AnyIn", "1-10")
    assert _holds("x", "AnyNotIn", ["a"]) and not _holds(["a"], "AllNotIn", ["a"])
    with pytest.raises(kv.KyvernoError):
        _holds("a", "Resembles", ["a"])


def test_a_duration_is_held_to_a_duration_or_to_seconds() -> None:
    assert _holds("2h", "DurationGreaterThan", "1h30m") and _holds("90s", "DurationLessThanOrEquals", 90)
    assert not _holds("1h", "DurationLessThan", "60m") and _holds("1h", "DurationGreaterThanOrEquals", "60m")
