"""Kyverno's generate rules as files, and the check that stands in for synchronize (G658).

``tests/data/kyverno_generate_answers.json`` is what `kyverno apply -o` of Kyverno 1.19.2 wrote for the generate
rules of its policy library and for made-up ones; ``scripts/kyverno_generate_parity.py --record`` writes it and
asks Kyverno again.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import kyverno_generate as kg

Obj = dict[str, Any]
RECORD = json.loads((Path(__file__).parent / "data" / "kyverno_generate_answers.json").read_text(encoding="utf-8"))
SPACE: Obj = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a", "labels": {"env": "dev"}}}
WEB: Obj = {
    "apiVersion": "apps/v1", "kind": "Deployment",
    "metadata": {"name": "web", "namespace": "shop", "labels": {"app": "web"}, "annotations": {"csv": "a,b"}},
    "spec": {"replicas": 3},
}  # fmt: skip
BASE: Obj = {
    "apiVersion": "v1", "kind": "ConfigMap",
    "metadata": {"name": "base", "namespace": "default", "uid": "u-1", "resourceVersion": "7",
                 "creationTimestamp": "2024-01-01T00:00:00Z", "labels": {"copy": "yes"},
                 "managedFields": [{"manager": "kubectl"}],
                 "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "o", "uid": "z"}]},
    "data": {"k": "v"},
}  # fmt: skip


def policy(generate: Obj, kinds: Any = ("Namespace",), **rule: Any) -> Obj:
    made = {"name": "r", "match": {"any": [{"resources": {"kinds": list(kinds)}}]}, "generate": generate, **rule}
    return {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": "p"},
        "spec": {"rules": [made]},
    }


def config_map(**more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "ConfigMap", "name": "made", "namespace": "{{request.object.metadata.name}}",
            **more}  # fmt: skip


def run(generate: Obj, objects: list[Obj], kinds: Any = ("Namespace",), options: kg.Options | None = None,
        **rule: Any) -> dict[str, Any]:  # fmt: skip
    return kg.materialize([policy(generate, kinds, **rule)], kg.FileSource(objects), options)


def only(report: dict[str, Any]) -> kg.Row:
    assert len(report["rows"]) == 1, report["rows"]
    return report["rows"][0]  # type: ignore[no-any-return]


def test_every_recorded_answer_of_kyverno_is_generated_again() -> None:
    with_objects = 0
    for case in RECORD["cases"]:
        report = kg.materialize([case["policy"]], kg.FileSource([case["trigger"]]), kg.Options(kyverno_labels=True))
        mine = [o for row in report["rows"] if row.outcome == "generated" for o in row.objects]
        assert not [row for row in report["rows"] if row.outcome == "refused"], (case["policy"]["metadata"], report)
        key = lambda o: json.dumps(o, sort_keys=True)  # noqa: E731
        assert sorted(map(key, mine)) == sorted(map(key, case["kyverno"])), case["policy"]["metadata"]["name"]
        with_objects += bool(case["kyverno"])
    assert with_objects >= 40, with_objects  # the record must hold objects, and not only triggers with none


def test_the_resource_is_what_the_rule_says_with_the_trigger_s_values_in_it() -> None:
    row = only(run(config_map(data={"data": {"env": "{{request.object.metadata.labels.env}}", "n": 5}}), [SPACE]))
    assert row.outcome == "generated"
    meta = {"name": "made", "namespace": "team-a"}
    assert row.objects == [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": {"env": "dev", "n": 5}}]


def test_kyverno_s_own_labels_are_left_out_unless_asked_for() -> None:
    gen = config_map(data={"metadata": {"labels": {"mine": "yes"}}})
    assert only(run(gen, [SPACE])).objects[0]["metadata"]["labels"] == {"mine": "yes"}
    labels = only(run(gen, [SPACE], options=kg.Options(kyverno_labels=True))).objects[0]["metadata"]["labels"]
    assert labels["app.kubernetes.io/managed-by"] == "kyverno" and labels["mine"] == "yes"
    assert (
        labels["generate.kyverno.io/policy-name"] == "p" and labels["generate.kyverno.io/trigger-kind"] == "Namespace"
    )


def test_a_trigger_the_rule_does_not_match_is_no_row_at_all() -> None:
    assert run(config_map(data={}), [WEB])["rows"] == []


def test_preconditions_that_do_not_hold_generate_nothing_and_say_so() -> None:
    pre = {"all": [{"key": "{{request.object.metadata.name}}", "operator": "Equals", "value": "other"}]}
    row = only(run(config_map(data={}), [SPACE], preconditions=pre))
    assert (row.outcome, row.objects) == ("nothing", [])


def test_an_error_of_kyverno_is_an_error_and_not_nothing() -> None:
    row = only(run(config_map(data={"data": {"a": "{{request.object.metadata.labels.nope}}"}}), [SPACE]))
    assert row.outcome == "error" and "nope" in row.reason
    report = run(config_map(data={"data": {"a": "{{request.object.metadata.labels.nope}}"}}), [SPACE])
    assert kg.exit_code(report) == 1


def test_who_made_the_request_is_not_in_a_file_and_is_not_determined() -> None:
    row = only(run(config_map(data={"data": {"by": "{{request.userInfo.username}}"}}), [SPACE]))
    assert row.outcome == "refused" and "userInfo" in row.reason
    assert kg.exit_code(run(config_map(data={"data": {"by": "{{request.userInfo.username}}"}}), [SPACE])) == 5


def test_what_the_api_server_sets_is_not_determined_from_a_file_and_read_when_it_is_there() -> None:
    gen = config_map(data={"data": {"uid": "{{request.object.metadata.uid}}"}})
    assert only(run(gen, [SPACE])).outcome == "refused"
    with_uid = {**SPACE, "metadata": {**SPACE["metadata"], "uid": "abc"}}
    assert only(run(gen, [with_uid])).objects[0]["data"] == {"uid": "abc"}


def test_a_whole_number_read_in_a_way_that_tells_integer_from_float_is_refused() -> None:
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "m", "namespace": "shop"}
    same = only(run({**gen, "data": {"data": {"n": "{{request.object.spec.replicas}}"}}}, [WEB], ["Deployment"]))
    assert same.objects[0]["data"] == {"n": 3}
    told = only(run({**gen, "data": {"data": {"n": "{{request.object.spec.replicas > `2`}}"}}}, [WEB], ["Deployment"]))
    assert told.outcome == "refused" and "integer" in told.reason


def test_a_clone_is_the_source_without_what_belongs_to_the_source_alone() -> None:
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "base", "namespace": "{{request.object.metadata.name}}",
           "synchronize": True, "clone": {"namespace": "default", "name": "base"}}  # fmt: skip
    row = next(r for r in run(gen, [SPACE, BASE])["rows"] if r.trigger == "Namespace/team-a")
    meta = {"name": "base", "namespace": "team-a", "labels": {"copy": "yes"}}
    assert row.objects == [{"apiVersion": "v1", "kind": "ConfigMap", "data": {"k": "v"}, "metadata": meta}]


def test_the_source_of_a_clone_that_is_not_among_the_files_is_not_determined() -> None:
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "base", "namespace": "{{request.object.metadata.name}}",
           "clone": {"namespace": "default", "name": "base"}}  # fmt: skip
    row = only(run(gen, [SPACE]))
    assert row.outcome == "refused" and "not among the files" in row.reason


def test_a_secret_is_never_written_and_what_it_holds_is_nowhere(tmp_path: Path) -> None:
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "regcred", "namespace": "default"},
              "data": {".dockerconfigjson": "aHVudGVyMg=="}, "stringData": {"password": "hunter2"}}  # fmt: skip
    gen = {"apiVersion": "v1", "kind": "Secret", "name": "regcred", "namespace": "{{request.object.metadata.name}}",
           "synchronize": True, "clone": {"namespace": "default", "name": "regcred"}}  # fmt: skip
    report = run(gen, [SPACE, secret])
    row = only(report)
    assert row.objects == [] and row.secrets[0]["copyOf"] == {"namespace": "default", "name": "regcred"}
    written = kg.write(report, tmp_path / "out", yaml.safe_dump)
    assert written == ["team-a/secret-regcred.secret-not-written.txt"]
    everything = repr(report) + "".join(p.read_text() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert "hunter2" not in everything and "aHVudGVyMg" not in everything
    made = only(run(config_map(kind="Secret", data={"stringData": {"p": "{{request.object.metadata.name}}"}}), [SPACE]))
    assert made.objects == [] and made.secrets[0]["copyOf"] is None


def test_a_clone_list_copies_every_source_the_selector_takes() -> None:
    other = {**BASE, "metadata": {"name": "skipped", "namespace": "default", "labels": {"copy": "no"}}}
    gen = {"namespace": "{{request.object.metadata.name}}", "synchronize": True,
           "cloneList": {"namespace": "default", "kinds": ["v1/ConfigMap"],
                         "selector": {"matchLabels": {"copy": "yes"}}}}  # fmt: skip
    row = next(r for r in run(gen, [SPACE, BASE, other])["rows"] if r.trigger == "Namespace/team-a")
    assert [(o["metadata"]["namespace"], o["metadata"]["name"]) for o in row.objects] == [("team-a", "base")]


def test_foreach_makes_one_resource_for_each_element() -> None:
    each = {"list": "request.object.metadata.annotations.csv | split(@, ',')", "apiVersion": "v1",
            "kind": "ConfigMap", "name": "cm-{{element}}-{{elementIndex}}", "namespace": "shop",
            "data": {"data": {"v": "{{element}}"}}}  # fmt: skip
    row = only(run({"foreach": [each]}, [WEB], ["Deployment"]))
    assert [o["metadata"]["name"] for o in row.objects] == ["cm-a-0", "cm-b-1"]
    assert [o["data"] for o in row.objects] == [{"v": "a"}, {"v": "b"}]


def test_the_rule_s_preconditions_hold_back_a_foreach_as_kyverno_s_controller_does() -> None:
    # Kyverno's command line runs the foreach all the same; its controller applies only a rule that passes.
    each = {"list": "`[1]`", "apiVersion": "v1", "kind": "ConfigMap", "name": "x", "namespace": "shop", "data": {}}
    pre = {"all": [{"key": "{{request.object.metadata.name}}", "operator": "Equals", "value": "other"}]}
    assert only(run({"foreach": [each]}, [WEB], ["Deployment"], preconditions=pre)).outcome == "nothing"


def test_the_index_of_an_element_is_an_integer_that_jmespath_takes_for_no_number() -> None:
    each = {"list": "`[1]`", "apiVersion": "v1", "kind": "ConfigMap", "name": "x", "namespace": "shop",
            "data": {"data": {"t": "{{ type(elementIndex) }}"}}}  # fmt: skip
    assert only(run({"foreach": [each]}, [WEB], ["Deployment"])).outcome == "error"


@pytest.mark.parametrize(
    ("rule", "word"),
    [
        ({"context": [{"name": "c", "apiCall": {"urlPath": "/api/v1/namespaces"}}]}, "apiCall"),
        ({"context": [{"name": "c", "configMap": {"name": "x", "namespace": "y"}}]}, "configMap"),
        ({"context": [{"name": "c", "variable": {"value": 1}}]}, "variable"),
        ({"skipBackgroundRequests": False}, "skipBackgroundRequests"),
        ({"celPreconditions": [{"expression": "true"}]}, "celPreconditions"),
        ({"match": {"any": [{"resources": {"kinds": ["Namespace"], "operations": ["DELETE"]}}]}}, "DELETE"),
    ],
)
def test_what_is_not_followed_is_refused_with_its_name_and_is_not_nothing_to_do(rule: Obj, word: str) -> None:
    report = run(config_map(data={}), [SPACE], **rule)
    for row in report["rows"]:  # a rule that runs on DELETE alone matches no trigger that is there
        assert row.outcome == "refused" and word in row.reason and row.objects == []
    assert word in report["rules"][0]["refused"] and kg.exit_code(report) == 5
    assert report["summary"]["objects"] == 0 and report["summary"]["notDetermined"] >= 1


def test_a_namespaced_policy_and_two_patterns_in_one_rule_are_refused() -> None:
    made = policy(config_map(data={}))
    report = kg.materialize([{**made, "kind": "Policy"}], kg.FileSource([SPACE]))
    assert only(report).outcome == "refused"
    both = config_map(data={}, clone={"namespace": "a", "name": "b"})
    assert "more than one" in only(run(both, [SPACE])).reason


def test_a_text_kyverno_s_yaml_reads_as_something_else_is_refused() -> None:
    text = "data:\n  n: 5\n  on: plain\n  quoted: 'n'\n"
    odd, other_way = kg.odd_scalars(text)
    assert "n" in odd and not other_way
    assert kg.odd_scalars("at: 1:30\n")[1] is True
    report = kg.materialize([policy(config_map(data={"data": {"n": "x"}}))], kg.FileSource([SPACE]), odd=odd)
    assert only(report).outcome == "refused" and "without quotes" in only(report).reason


def test_a_trigger_without_a_namespace_is_not_determined_until_one_is_given() -> None:
    bare = {**WEB, "metadata": {"name": "web"}}
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "m", "namespace": "{{request.namespace}}", "data": {}}
    assert only(run(gen, [bare], ["Deployment"])).outcome == "refused"
    report = kg.materialize([policy(gen, ["Deployment"])], kg.FileSource([bare], namespace="shop"))
    assert only(report).objects[0]["metadata"]["namespace"] == "shop"


def test_two_triggers_that_make_one_resource_differently_are_not_determined() -> None:
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "one", "namespace": "shared",
           "data": {"data": {"from": "{{request.object.metadata.name}}"}}}  # fmt: skip
    other = {**SPACE, "metadata": {"name": "team-b"}}
    report = run(gen, [SPACE, other])
    assert {r.outcome for r in report["rows"]} == {"refused"} and report["summary"]["objects"] == 0


def test_a_rule_is_not_run_on_what_it_generated_itself() -> None:
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "gen-{{request.object.metadata.name}}",
           "namespace": "default", "data": {"data": {"of": "{{request.object.metadata.name}}"}}}  # fmt: skip
    first = run(gen, [BASE], ["ConfigMap"])
    made = only(first).objects[0]
    again = run(gen, [BASE, made], ["ConfigMap"])
    assert [(r.trigger, r.outcome) for r in again["rows"]] == [
        ("ConfigMap/default/base", "generated"), ("ConfigMap/default/gen-base", "nothing")]  # fmt: skip
    assert again["summary"]["objects"] == 1


def test_too_many_resources_from_one_trigger_are_refused_and_do_not_fill_the_disk() -> None:
    each = {"list": "request.object.spec.many", "apiVersion": "v1", "kind": "ConfigMap", "name": "c-{{elementIndex}}",
            "namespace": "shop", "data": {}}  # fmt: skip
    big = {**WEB, "spec": {"many": list(range(kg.MAX_PER_TRIGGER + 5))}}
    row = only(run({"foreach": [each]}, [big], ["Deployment"]))
    assert row.outcome == "refused" and row.objects == []


@pytest.mark.parametrize("name", ["../../etc/passwd", "a/b", "..", ".", "%2e%2e"])
def test_a_name_the_api_server_refuses_is_kyverno_s_error_and_no_file(name: str, tmp_path: Path) -> None:
    trigger = {**SPACE, "metadata": {"name": "t", "annotations": {"n": name}}}
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "{{request.object.metadata.annotations.n}}",
           "namespace": "default", "data": {}}  # fmt: skip
    report = run(gen, [trigger])
    assert only(report).outcome == "error"
    assert kg.write(report, tmp_path / "out", yaml.safe_dump) == []


@pytest.mark.parametrize("name", ["..hidden", "a\x00b", "a\nb", "x" * 400, "CON", "-rf", "é\u202e", "a b", "~"])
def test_no_generated_name_or_namespace_leaves_the_output_directory(name: str, tmp_path: Path) -> None:
    trigger = {**SPACE, "metadata": {"name": "t", "annotations": {"n": name}}}
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "{{request.object.metadata.annotations.n}}",
           "namespace": "{{request.object.metadata.annotations.n}}", "data": {}}  # fmt: skip
    report = run(gen, [trigger])
    out = tmp_path / "out"
    written = kg.write(report, out, yaml.safe_dump)
    assert len(written) == 1
    for relative in written:
        assert (out / relative).resolve().is_relative_to(out.resolve())
        assert all(c.isascii() and (c.isalnum() or c in "._-/") for c in relative), relative
        assert len(Path(relative).name) <= kg.MAX_FILE_NAME + 20
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out"]


def test_nothing_is_overwritten_and_a_link_is_not_followed(tmp_path: Path) -> None:
    report = run(config_map(data={}), [SPACE])
    out = tmp_path / "out"
    assert kg.write(report, out, yaml.safe_dump) == ["team-a/configmap-made.yaml"]
    with pytest.raises(FileExistsError):
        kg.write(report, out, yaml.safe_dump)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    linked = tmp_path / "linked"
    (linked / "team-a").mkdir(parents=True)
    (linked / "team-a" / "configmap-made.yaml").symlink_to(elsewhere / "stolen.yaml")
    with pytest.raises(FileExistsError):
        kg.write(report, linked, yaml.safe_dump)
    assert list(elsewhere.iterdir()) == []


def test_two_resources_whose_names_differ_only_in_case_get_two_files(tmp_path: Path) -> None:
    each = {"list": "`[\"Made\", \"made\"]`", "apiVersion": "v1", "kind": "ConfigMap", "name": "{{element}}",
            "namespace": "shop", "data": {"data": {"v": "{{element}}"}}}  # fmt: skip
    written = kg.write(run({"foreach": [each]}, [WEB], ["Deployment"]), tmp_path / "o", yaml.safe_dump)
    assert len(written) == 2 and len({w.lower() for w in written}) == 2


def test_a_variable_in_the_trigger_s_own_text_is_not_worked_out_inside_a_longer_text() -> None:
    sly = {**SPACE, "metadata": {"name": "t", "annotations": {"n": "{{request.object.metadata.name}}-{{ nope }}"}}}
    gen = config_map(namespace="default", data={"data": {"a": "v={{request.object.metadata.annotations.n}}"}})
    assert only(run(gen, [sly])).objects[0]["data"] == {"a": "v={{request.object.metadata.name}}-{{ nope }}"}


def _checked(gen: Obj, objects: list[Obj]) -> tuple[dict[str, Any], dict[str, Any]]:
    source = kg.FileSource(objects)
    report = kg.materialize([policy(gen)], source)
    return report, kg.check(report, source)


def test_the_check_says_present_missing_and_drifted_and_exits_by_them() -> None:
    gen = config_map(synchronize=True, data={"data": {"k": "v"}, "metadata": {"labels": {"a": "b"}}})
    there = {"apiVersion": "v1", "kind": "ConfigMap", "data": {"k": "v", "more": "kept"},
             "metadata": {"name": "made", "namespace": "team-a", "uid": "u",
                          "labels": {"a": "b", "extra": "x"}}}  # fmt: skip
    report, checked = _checked(gen, [SPACE, there])
    assert checked["resources"][0]["state"] == "present" and kg.exit_code(report, checked) == 0
    report, checked = _checked(gen, [SPACE])
    assert checked["resources"][0]["state"] == "missing" and kg.exit_code(report, checked) == 1
    changed = {**there, "data": {"k": "other"}}
    report, checked = _checked(gen, [SPACE, changed])
    assert checked["resources"][0]["state"] == "drifted" and "data.k" in checked["resources"][0]["reason"]
    assert kg.exit_code(report, checked) == 1


def test_a_drift_kyverno_would_have_left_is_said_and_does_not_fail_the_check() -> None:
    gen = config_map(data={"data": {"k": "v"}})  # no synchronize
    changed = {"apiVersion": "v1", "kind": "ConfigMap", "data": {"k": "other"},
               "metadata": {"name": "made", "namespace": "team-a"}}  # fmt: skip
    report, checked = _checked(gen, [SPACE, changed])
    assert checked["resources"][0]["state"] == "driftedUnsynchronized" and kg.exit_code(report, checked) == 0
    report, checked = _checked(gen, [SPACE])
    assert checked["resources"][0]["state"] == "missing"  # Kyverno makes it whether or not it synchronizes


def test_a_rule_that_is_refused_keeps_the_check_from_saying_all_is_there() -> None:
    gen = config_map(data={"data": {"by": "{{request.userInfo.username}}"}})
    report, checked = _checked(gen, [SPACE])
    assert checked["resources"] == [] and kg.exit_code(report, checked) == 5


class _World:
    """A cluster that answers from a dict and counts what it was asked."""

    source = "a cluster in a test"

    def __init__(self, held: dict[str, list[Obj]]) -> None:
        self.held, self.unread, self.asked = held, {}, []

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        self.asked.append(resource)
        if resource not in self.held:
            self.unread[resource] = "forbidden"
            return None
        return [o for o in self.held[resource] if namespace is None or o["metadata"].get("namespace") == namespace]


def test_a_cluster_is_read_for_the_kinds_the_rules_name_and_never_for_a_secret() -> None:
    world = _World({"namespaces": [{"metadata": {"name": "team-a", "uid": "n-1"}}], "configmaps": []})
    source = kg.LiveSource(world)
    gen = config_map(synchronize=True, data={"data": {"uid": "{{request.object.metadata.uid}}"}})
    report = kg.materialize([policy(gen)], source)
    assert only(report).objects[0]["data"] == {"uid": "n-1"}
    assert kg.check(report, source)["resources"][0]["state"] == "missing"
    clone = {"apiVersion": "v1", "kind": "Secret", "name": "s", "namespace": "{{request.object.metadata.name}}",
             "clone": {"namespace": "default", "name": "s"}}  # fmt: skip
    report = kg.materialize([policy(clone)], source)
    assert only(report).secrets and kg.check(report, source)["resources"][0]["state"] == "notDetermined"
    assert "secrets" not in world.asked


def test_a_kind_the_cluster_is_not_read_for_is_not_determined() -> None:
    source = kg.LiveSource(_World({}))
    report = kg.materialize([policy(config_map(data={}), ["example.com/v1/Widget"])], source)
    assert report["rows"] == [] and report["unread"] and kg.exit_code(report) == 5
    report = kg.materialize([policy(config_map(data={}))], source)  # namespaces: the read is forbidden
    assert report["unread"] and kg.exit_code(report) == 5


def test_what_the_read_of_a_cluster_masks_is_never_taken_for_the_object() -> None:
    # kube-noob's read of a cluster shows no ConfigMap's data and masks what kubectl applied last.
    applied = {"kubectl.kubernetes.io/last-applied-configuration": "<redacted>"}
    base = {"metadata": {"name": "base", "namespace": "default", "annotations": applied, "labels": {"a": "b"}},
            "data": {"k": "<redacted 1 bytes>"}}  # fmt: skip
    world = _World({"namespaces": [{"metadata": {"name": "team-a"}}], "configmaps": [base]})
    source = kg.LiveSource(world)
    clone = {"apiVersion": "v1", "kind": "ConfigMap", "name": "base", "namespace": "{{request.object.metadata.name}}",
             "synchronize": True, "clone": {"namespace": "default", "name": "base"}}  # fmt: skip
    row = only(kg.materialize([policy(clone)], source))
    assert row.objects == [] and row.secrets[0]["kind"] == "ConfigMap"  # a copy of masks is not written
    reads = {"apiVersion": "v1", "kind": "ConfigMap", "name": "m", "namespace": "default",
             "data": {"data": {"k": "{{request.object.data.k}}"}}}  # fmt: skip
    row = only(kg.materialize([policy(reads, ["ConfigMap"])], source))
    assert row.outcome == "refused" and "ConfigMap holds" in row.reason
    label = {"apiVersion": "v1", "kind": "ConfigMap", "name": "m", "namespace": "default",
             "data": {"data": {"a": "{{request.object.metadata.labels.a}}"}}}  # fmt: skip
    assert only(kg.materialize([policy(label, ["ConfigMap"])], source)).objects[0]["data"] == {"a": "b"}
    note = {**label, "data": {"data": {"a": "{{request.object.metadata.annotations.*}}"}}}
    assert only(kg.materialize([policy(note, ["ConfigMap"])], source)).outcome == "refused"


def test_the_check_does_not_call_a_masked_value_a_drift() -> None:
    there = {"metadata": {"name": "made", "namespace": "team-a",
                          "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "<redacted>"}},
             "data": {"k": "<redacted 1 bytes>"}}  # fmt: skip
    world = _World({"namespaces": [{"metadata": {"name": "team-a"}}], "configmaps": [there]})
    source = kg.LiveSource(world)
    report = kg.materialize([policy(config_map(synchronize=True, data={"data": {"k": "v"}}))], source)
    checked = kg.check(report, source)
    assert checked["resources"][0]["state"] == "notDetermined" and kg.exit_code(report, checked) == 5
    report = kg.materialize([policy(config_map(synchronize=True, data={"metadata": {"labels": {}}}))], source)
    assert kg.check(report, source)["resources"][0]["state"] == "present"  # what is masked is not what is compared


def test_when_kyverno_generates_and_what_it_deletes_are_notes_on_the_rule() -> None:
    plain = run(config_map(synchronize=True, data={}), [SPACE])["rules"][0]
    assert not plain["generateExisting"] and len(plain["notes"]) == 2
    made = policy(config_map(synchronize=True, orphanDownstreamOnPolicyDelete=True, data={}))
    made["spec"]["generateExisting"] = True  # the older place for it, which the library still uses
    said = kg.materialize([made], kg.FileSource([SPACE]))["rules"][0]
    assert said["generateExisting"] and said["orphanDownstreamOnPolicyDelete"] and said["notes"] == []


def test_what_a_secret_that_is_a_trigger_holds_reaches_no_generated_resource() -> None:
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db", "namespace": "shop"},
              "data": {"password": "aHVudGVyMg=="}, "stringData": {"plain": "hunter2"}, "type": "Opaque"}  # fmt: skip
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "leak", "namespace": "shop"}
    for read in ("{{request.object.data.password}}", "{{request.object.stringData.plain}}", "{{request.object}}",
                 "{{ to_string(request.object) }}", "{{ request.object.* | [0] }}"):  # fmt: skip
        report = run({**gen, "data": {"data": {"v": read}}}, [secret], ["Secret"])
        assert only(report).outcome == "refused", read
        assert "hunter2" not in repr(report) and "aHVudGVyMg" not in repr(report)
    named = only(run({**gen, "data": {"data": {"v": "{{request.object.metadata.name}}-{{request.object.type}}"}}},
                     [secret], ["Secret"]))  # fmt: skip
    assert named.objects[0]["data"] == {"v": "db-Opaque"}
