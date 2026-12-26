"""What an independent review found in `policy scan` and its lookups, each held to what Kyverno 1.19.2 answered (G662).

Most of it was one mistake in many places: something the files do not say, or that was not read, was taken for absent,
and a rule passed. Where Kyverno has another answer than a pass, there must be none here."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cel
from kube_noob import kyverno_generate as kg
from kube_noob import kyverno_scan as ks
from kube_noob import kyverno_vars as kv
from kube_noob.cli import main

Obj = dict[str, Any]
TEAM: Obj = {"message": "a team label", "pattern": {"metadata": {"labels": {"team": "?*"}}}}


def _policy(validate: Obj, *kinds: str, name: str = "p", **more: Any) -> Obj:
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": list(kinds or ["ConfigMap"])}}]},
            "validate": validate, **more}  # fmt: skip
    notes = {"pod-policies.kyverno.io/autogen-controllers": "none"}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name, "annotations": notes},
            "spec": {"background": True, "rules": [rule]}}  # fmt: skip


def _deny(key: Any, operator: str, value: Any) -> Obj:
    return {"message": "no", "deny": {"conditions": {"any": [{"key": key, "operator": operator, "value": value}]}}}


def _of(kind: str, name: str, api: str = "v1", namespace: str | None = "default", **more: Any) -> Obj:
    meta = {"name": name, **({"namespace": namespace} if namespace else {}), **more.pop("metadata", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **more}


def _scan(policy: Obj, *objects: Any, **options: Any) -> dict[str, Any]:
    return ks.scan([policy], kg.FileSource(list(objects), "default"), ks.Options(**options))


def _words(policy: Obj, *objects: Any, **options: Any) -> list[str]:
    return [r.word for r in _scan(policy, *objects, **options)["results"]]


def _looks_up(path: str, value: Any = 0, operator: str = "GreaterThan", **more: Any) -> Obj:
    entry = {"name": "t", "apiCall": {"urlPath": path, **more}}
    return _policy(_deny("{{ t }}", operator, value), context=[entry])


TRIGGER = _of("ConfigMap", "trigger", data={"host": "*.example.com"})


# -- what was not read is said -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "lost",
    [
        [_of("Job", "in-a-bare-list", "batch/v1")],
        {"apiVersion": "batch/v1", "Kind": "Job", "metadata": {"name": "typo-in-kind"}},
        "text",
    ],
)
def test_a_document_that_is_no_object_is_not_passed_over(lost: Any) -> None:
    good = _of("Job", "good", "batch/v1", metadata={"labels": {"team": "a"}})
    report = _scan(_policy(TEAM, "Job"), good, lost)
    assert [r.word for r in report["results"]] == ["pass"]
    assert report["unread"] and ks.exit_code(report) == 5


def test_an_object_whose_name_the_api_server_makes_is_held_to_the_rule() -> None:
    made = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"generateName": "import-"}}
    report = _scan(_policy(TEAM, "Job"), made)
    assert [r.word for r in report["results"]] == ["fail"] and ks.exit_code(report) == 1


def test_a_policy_of_another_kind_beside_the_ones_that_are_read_is_named() -> None:
    other = {"apiVersion": "policies.kyverno.io/v1", "kind": "ValidatingPolicy", "metadata": {"name": "no-latest"}}
    source = kg.FileSource([_of("ConfigMap", "a", metadata={"labels": {"team": "a"}})], "default")
    report = ks.scan([_policy(TEAM), other], source, ks.Options())
    assert [r.word for r in report["results"]] == ["pass"]
    assert any("no-latest" in line for line in report["unread"]) and ks.exit_code(report) == 5


def test_a_policy_kyverno_does_not_take_has_no_answer() -> None:
    labelled = _of("ConfigMap", "a", metadata={"labels": {"team": "a"}})
    every, twice, one = _policy(TEAM, "*"), _policy(TEAM), _policy(TEAM)
    twice["spec"]["rules"] *= 2
    one["spec"]["applyRules"] = "One"  # taken: the rules after the first that applies are not asked
    one["spec"]["rules"].append({**one["spec"]["rules"][0], "name": "s"})
    for policy, why in ((every, "every kind"), (twice, "two rules of one name"), (one, "applyRules")):
        report = _scan(policy, labelled)
        assert "pass" not in {r.word for r in report["results"]} and ks.exit_code(report) == 5, why
        assert report["unread"], why


def test_a_run_in_which_nothing_was_asked_is_no_all_clear(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p, f = tmp_path / "p.yaml", tmp_path / "f.yaml"
    p.write_text(yaml.safe_dump(_policy(TEAM, "Secret")))
    f.write_text(yaml.safe_dump(TRIGGER))
    assert main(["policy", "scan", "-p", str(p), "-f", str(f)]) == 5
    assert "looked at no object" in capsys.readouterr().out


def test_a_namespace_that_is_a_list_is_no_crash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p, f = tmp_path / "p.yaml", tmp_path / "f.yaml"
    p.write_text(yaml.safe_dump(_policy(TEAM)))
    f.write_text(yaml.safe_dump({**TRIGGER, "metadata": {"name": "a", "namespace": ["x"]}}))
    assert main(["policy", "scan", "-p", str(p), "-f", str(f)]) in {2, 5}
    said = capsys.readouterr()
    assert "a bug in kube-noob" not in said.out + said.err


def test_an_exception_with_a_key_twice_is_not_followed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p, f, e = tmp_path / "p.yaml", tmp_path / "f.yaml", tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(_policy(TEAM)))
    f.write_text(yaml.safe_dump(TRIGGER))
    e.write_text(
        "apiVersion: kyverno.io/v2\nkind: PolicyException\nmetadata: {name: e, namespace: default}\nspec:\n"
        "  exceptions: [{policyName: p, ruleNames: [r]}]\n  match: {any: [{resources: {kinds: [Secret]}}]}\n"
        "  match: {any: [{resources: {kinds: [ConfigMap]}}]}\n"
    )
    assert main(["policy", "scan", "-p", str(p), "-f", str(f), "--exception", str(e)]) == 2
    assert "twice" in capsys.readouterr().err


# -- where an object is ------------------------------------------------------------------------------------------------


def _crd(scope: str) -> Obj:
    names = {"plural": "probes", "kind": "Probe"}
    versions = [{"name": "v1", "served": True, "storage": True}]
    return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "probes.kn.test"},
            "spec": {"group": "kn.test", "scope": scope, "names": names, "versions": versions}}  # fmt: skip


def test_an_object_of_a_custom_kind_without_a_namespace_is_in_the_one_it_would_be_made_in() -> None:
    policy = _policy(TEAM, "kn.test/v1/Probe")
    policy = {**policy, "kind": "Policy", "metadata": {**policy["metadata"], "namespace": "default"}}
    probe = _of("Probe", "x", "kn.test/v1", None)
    assert _words(policy, probe, _crd("Namespaced")) == ["fail"]
    assert _words(policy, probe, _crd("Cluster")) == []  # a Policy of a namespace is for what is in it
    assert "pass" not in _words(policy, probe)


# -- what a lookup is answered from ------------------------------------------------------------------------------------


def test_what_the_api_server_fills_in_of_an_object_that_is_looked_up_is_not_taken_for_absent() -> None:
    service = _of("Service", "web", spec={"ports": [{"port": 80}], "selector": {"a": "b"}})
    secret = _of("Secret", "s", stringData={"mode": "weak"})
    path = "/api/v1/namespaces/default/"
    kind = _looks_up(path + "services/web", "ClusterIP", "Equals", jmesPath="spec.type || 'none'")
    mode = _looks_up(path + "secrets/s", "d2Vhaw==", "Equals", jmesPath="data.mode || ''")
    assert _words(kind, TRIGGER, service) == ["undetermined"]
    assert _words(mode, TRIGGER, secret) == ["undetermined"]
    # Written by `kubectl get -o yaml`, it is what the server holds, but for the managed fields.
    stored = _of("Service", "web", spec={"type": "ClusterIP"}, metadata={"uid": "u", "resourceVersion": "1"})
    assert _words(kind, TRIGGER, stored) == ["fail"]
    fields = _looks_up(path + "services/web", 0, jmesPath="length(metadata.managedFields || `[]`)")
    assert _words(fields, TRIGGER, stored) == ["undetermined"]


@pytest.mark.parametrize(
    "path",
    ["/apis/policy/v1beta1/namespaces/default/poddisruptionbudgets", "/apis/kn.test/v2/namespaces/default/probes",
     "/api/v2/namespaces/default/pods"],
)  # fmt: skip
def test_a_version_the_api_server_does_not_serve_has_no_empty_list(path: str) -> None:
    policy = _looks_up(path, jmesPath="items | length(@)")
    assert not {"pass", "skip"} & set(_words(policy, TRIGGER, _crd("Namespaced"), complete=True))


@pytest.mark.parametrize(
    ("selector", "words"),
    [("host={{ request.object.data.host }}", ["error"]), ("app=x", ["pass"]), ("-app", ["error"]),
     ("app>1", ["pass"]), ("app>x", ["error"]), ("app>=1", ["error"]), ("app>-1", ["error"]), ("!app>1", ["error"]),
     ("app<9223372036854775808", ["error"]),
     ("app tier", ["undetermined"])],
)  # fmt: skip
def test_a_selector_the_api_server_refuses_is_an_error_and_no_empty_list(selector: str, words: list[str]) -> None:
    path = f"/api/v1/namespaces/default/pods?labelSelector={selector}"
    assert _words(_looks_up(path, jmesPath="items | length(@)"), TRIGGER, complete=True) == words


@pytest.mark.parametrize("more", [{"default": "{{ request.object.metadata.labels.nope }}"},
                                  {"jmesPath": "{{ request.object.metadata.labels.nope }}"}])  # fmt: skip
def test_a_variable_without_a_value_in_a_call_is_an_error_also_where_it_is_not_needed(more: Obj) -> None:
    call = {"jmesPath": "items | length(@)", **more}
    assert _words(_looks_up("/api/v1/namespaces/default/pods", **call), TRIGGER, complete=True) == ["error"]


def test_an_object_that_is_in_the_files_twice_is_not_counted_twice() -> None:
    pod = _of("Pod", "a", spec={"containers": [{"name": "c", "image": "nginx"}]})
    two = _looks_up("/api/v1/namespaces/default/pods", 1, jmesPath="items | length(@)")
    assert _words(two, TRIGGER, pod, complete=True) == ["pass"]
    assert _words(two, TRIGGER, pod, pod, complete=True) == ["undetermined"]


# -- the ConfigMap of a context, through the admission policy ----------------------------------------------------------


def test_a_config_map_without_data_has_none_and_two_of_one_name_have_no_answer() -> None:
    entry = {"name": "m", "configMap": {"name": "allowed", "namespace": "default"}}
    policy = _policy(_deny("{{ length(m.data) }}", "GreaterThan", 5), "kn.test/v1/Probe", context=[entry])
    probe = _of("Probe", "x", "kn.test/v1")
    full, empty = _of("ConfigMap", "allowed", data={"a": "b"}), _of("ConfigMap", "allowed")
    assert _words(policy, probe, full, _crd("Namespaced")) == ["pass"]
    assert _words(policy, probe, empty, _crd("Namespaced")) == ["error"]
    assert _words(policy, probe, full, empty, _crd("Namespaced")) == ["undetermined"]


# -- what a request holds and an object that is there does not ---------------------------------------------------------


@pytest.mark.parametrize("key", ["request.name", "request.oldObject", "request.kind.kind", "request.resource.resource"])
def test_the_background_scan_holds_the_object_its_namespace_and_the_operation(key: str) -> None:
    """Kyverno knows no ``request.name`` there: an error, and the other side of a ``||``."""
    assert "pass" not in _words(_policy(_deny(f"{{{{ {key} }}}}", "Equals", "x")), TRIGGER)
    assert "pass" not in _words(_policy(_deny(f"{{{{ {key} || '' }}}}", "Equals", "")), TRIGGER)
    for there, value in (("request.namespace", "default"), ("request.operation", "CREATE")):
        assert _words(_policy(_deny(f"{{{{ {there} }}}}", "Equals", value)), TRIGGER) == ["fail"]


def test_a_field_a_read_of_a_cluster_leaves_out_is_not_taken_for_absent() -> None:
    held = ks.unknown(_of("ConfigMap", "a"), True)
    assert isinstance(held["metadata"]["managedFields"], cel.Unknown)
    assert "managedFields" not in ks.unknown(_of("ConfigMap", "a"), False)["metadata"]
    for asks in ("has(object.metadata.managedFields)", "object.metadata.?managedFields.orValue([]) == []"):
        with pytest.raises(cel.Unsupported):
            cel.evaluate(asks, {"object": held})


# -- sets, as Go prints a number and as Kyverno reads a range ----------------------------------------------------------


def _holds(key: Any, operator: str, value: Any) -> bool:
    return kv.holds({"all": [{"key": key, "operator": operator, "value": value}]}, kv.read({}), "CREATE", None)


def test_a_number_from_a_million_on_is_in_a_set_only_as_go_prints_it() -> None:
    for number, text, go in ((1000620000, "1000620000", "1.00062e+09"), (1000000, "1000000", "1e+06"),
                             (0.00001, "0.00001", "1e-05")):  # fmt: skip
        for operator in ("In", "AnyIn", "AllIn"):
            assert not _holds(number, operator, [text]) and _holds(number, operator, [go]), (number, operator)
        assert _holds(number, "AnyNotIn", [text]) and _holds(number, "NotIn", [text])
    assert _holds(999999, "AnyIn", ["999999"]) and _holds(0.0001, "AnyIn", ["0.0001"])


def test_the_text_of_a_range_is_in_the_range_and_a_number_too_large_is_no_set() -> None:
    assert _holds(["1-5"], "AnyIn", "1-5") and _holds(["1-5", "2"], "AllIn", "1-5")
    assert not _holds(["1-5"], "AllNotIn", "1-5")
    # A text that is a number no float holds is one text, and not a set of one: nothing is outside of it.
    assert _holds(["1e400"], "AnyIn", "1e400") and not _holds(["a"], "AnyNotIn", "1e400")


# -- the reports -------------------------------------------------------------------------------------------------------


def _reports(policy: Obj, *objects: Any, api: str = "wgpolicyk8s.io/v1alpha2") -> list[Obj]:
    return ks.policy_reports(_scan(policy, *objects), api)


def test_two_objects_of_one_identity_have_one_report_that_holds_both() -> None:
    bad, good = _of("ConfigMap", "a"), _of("ConfigMap", "a", metadata={"labels": {"team": "a"}})
    made = _reports(_policy(TEAM), bad, good)
    assert len({(r["metadata"].get("namespace"), r["metadata"]["name"]) for r in made}) == len(made)
    assert sum(r["summary"]["fail"] for r in made) == 1 and sum(r["summary"]["pass"] for r in made) == 1


def test_a_rule_that_was_not_read_is_in_the_reports_too() -> None:
    policy = _policy(TEAM)
    signed = {
        "name": "signed",
        "match": policy["spec"]["rules"][0]["match"],
        "verifyImages": [{"imageReferences": ["*"], "attestors": [{"entries": [{"keys": {"publicKeys": "x"}}]}]}],
    }
    policy["spec"]["rules"].append(signed)
    made = _reports(policy, _of("ConfigMap", "a", metadata={"labels": {"team": "a"}}))
    lost = [r for r in made if r["metadata"]["name"] == "kube-noob-not-read"]
    assert len(lost) == 1 and lost[0]["kind"] == "ClusterPolicyReport" and lost[0]["summary"]["error"] == 1
    assert lost[0]["results"][0]["policy"] == "p" and lost[0]["results"][0]["rule"] == "signed"
    assert "verify-images" in lost[0]["results"][0]["message"]


@pytest.mark.parametrize("api", ["wgpolicyk8s.io/v1alpha2", "openreports.io/v1alpha1"])
def test_the_message_is_in_the_field_the_report_has_for_it(api: str) -> None:
    made = _reports(_policy(TEAM), _of("ConfigMap", "a"), api=api)
    assert made[0]["apiVersion"] == api and "team label" in json.dumps(made[0]["results"][0]["message"])


def test_a_key_that_is_null_in_a_pattern_has_an_answer_only_where_it_makes_no_difference() -> None:
    """Asked of Kyverno 1.19.2: the first object is skipped by the pattern as written, and fails without the null."""
    crd = _crd("Namespaced")
    pattern = {"X(a)": "!1h", "(c)": [{"d": None}]}
    policy = _policy({"message": "no", "pattern": pattern}, "kn.test/v1/Probe")
    apart = _of("Probe", "x", "kn.test/v1", a="b", c=[{"d": "true"}])
    assert _words(policy, apart, crd) == ["undetermined"]
    assert "kubectl apply" in _scan(policy, apart, crd)["results"][0].message
    assert _words(policy, _of("Probe", "x", "kn.test/v1", c=[{"b": "x"}]), crd) == ["pass"]


def test_namespaces_that_may_not_be_read_are_said_and_a_rule_that_asks_about_them_is_not_determined() -> None:
    class Forbidden:
        source = "a cluster"
        unread = {"namespaces": "namespaces is forbidden (status 403)"}  # noqa: RUF012

        def items(self, plural: str, _namespace: str | None = None) -> list[Obj] | None:
            return None if plural == "namespaces" else [_of("ConfigMap", "a", metadata={"labels": {"team": "a"}})]

    asks = _policy(TEAM)
    asks["spec"]["rules"][0]["match"]["any"][0]["resources"]["namespaceSelector"] = {"matchLabels": {"env": "x"}}
    for policy, words in ((_policy(TEAM), ["pass"]), (asks, ["undetermined"])):
        report = ks.scan([policy], kg.LiveSource(Forbidden()), ks.Options())
        assert [r.word for r in report["results"]] == words
        assert len(report["missed"]) == 1 and "403" in report["missed"][0]
