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
from kube_noob import kyverno_vars as kv
from kube_noob import yamlio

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
        options = kg.Options(kyverno_labels=True, exceptions=tuple(case.get("exceptions", ())))
        report = kg.materialize([case["policy"]], kg.FileSource([case["trigger"]]), options)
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
    asked = kg.Options(kyverno_labels=True)
    bare = only(run(gen, [SPACE], options=asked))  # RTG-11: Kyverno's label carries the trigger's uid
    assert bare.outcome == "refused" and "metadata.uid" in bare.reason and bare.objects == []
    known = {**SPACE, "metadata": {**SPACE["metadata"], "uid": "n-1"}}
    labels = only(run(gen, [known], options=asked)).objects[0]["metadata"]["labels"]
    assert labels["generate.kyverno.io/trigger-uid"] == "n-1"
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
    assert row.objects == [] and row.unwritten[0]["copyOf"] == {"namespace": "default", "name": "regcred"}
    written = kg.write(report, tmp_path / "out", yaml.safe_dump)
    assert written == ["team-a/secret-regcred.secret-not-written.txt"]
    everything = repr(report) + "".join(p.read_text() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert "hunter2" not in everything and "aHVudGVyMg" not in everything
    made = only(run(config_map(kind="Secret", data={"stringData": {"p": "{{request.object.metadata.name}}"}}), [SPACE]))
    assert made.objects == [] and made.unwritten[0]["copyOf"] is None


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
        ({"context": [{"name": "c", "imageRegistry": {"reference": "nginx"}}]}, "imageRegistry"),
        ({"context": [{"name": "c", "globalReference": {"name": "x"}}]}, "globalReference"),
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


def test_an_entry_of_a_context_is_worked_out_and_a_lookup_is_answered_by_what_is_there() -> None:
    entries = [
        {"name": "size", "variable": {"value": "{{ request.object.metadata.labels.env }}-size"}},
        {"name": "limits", "configMap": {"name": "base", "namespace": "default"}},
        {"name": "others", "apiCall": {"urlPath": "/api/v1/namespaces", "jmesPath": "items[].metadata.name"}},
    ]
    made = config_map(data={"data": {"a": "{{ size }}", "b": "{{ limits.data.k }}"}})
    row = only(run(made, [SPACE, BASE], context=entries))
    assert row.objects[0]["data"] == {"a": "dev-size", "b": "v"}
    # What is not among the files may be in the cluster; a list is all there is only where that is said.
    lost = only(run(made, [SPACE], context=entries))
    assert lost.outcome == "refused" and "ConfigMap default/base" in lost.reason
    listing = config_map(data={"data": {"n": "{{ join(',', others) }}"}})
    assert only(run(listing, [SPACE], context=entries)).outcome == "refused"
    whole = run(listing, [SPACE], options=kg.Options(complete=True), context=entries)
    assert only(whole).objects[0]["data"] == {"n": "team-a"}
    assert only(run(made, [SPACE], options=kg.Options(complete=True), context=entries)).outcome == "error"


def test_the_entries_of_a_foreach_are_worked_out_for_each_element() -> None:
    each = {"list": "request.object.metadata.annotations.csv | split(@, ',')", "apiVersion": "v1",
            "kind": "ConfigMap", "name": "{{ called }}", "namespace": "shop", "data": {},
            "context": [{"name": "called", "variable": {"value": "cm-{{ element }}-{{ elementIndex }}"}}]}  # fmt: skip
    row = only(run({"foreach": [each]}, [WEB], ["Deployment"]))
    assert [o["metadata"]["name"] for o in row.objects] == ["cm-a-0", "cm-b-1"]


def test_a_namespaced_policy_and_two_patterns_in_one_rule_are_refused() -> None:
    made = policy(config_map(data={}))
    report = kg.materialize([{**made, "kind": "Policy"}], kg.FileSource([SPACE]))
    assert only(report).outcome == "refused"
    both = config_map(data={}, clone={"namespace": "a", "name": "b"})
    assert "more than one" in only(run(both, [SPACE])).reason


def test_what_is_written_is_read_by_kubectl_as_the_texts_kyverno_creates(tmp_path: Path) -> None:
    # RTG-04: `08`, `y`, `0o17`, `1e3` without quotes are numbers and a boolean to Kubernetes.
    texts = {"build": "08", "flag": "y", "mode": "0o17", "version": "1e3", "hex": "0x1F", "nul": "~", "t": "1:30",
             "date": "2001-01-01", "no": "NO", "plain": "text", "inf": ".inf", "under": "1_000"}  # fmt: skip
    trigger = {**SPACE, "metadata": {"name": "team-a", "annotations": texts}}
    gen = config_map(synchronize=True, data={"data": "{{request.object.metadata.annotations}}"})
    report = run(gen, [trigger])
    assert only(report).objects[0]["data"] == texts
    written = kg.write(report, tmp_path / "out", yamlio.dump_yaml)
    text = (tmp_path / "out" / written[0]).read_text(encoding="utf-8")
    (back,) = [d.data for d in yamlio.load_documents(text, as_kubectl=True)]
    assert back["data"] == texts and all(isinstance(v, str) for v in back["data"].values())
    source = kg.FileSource([trigger, back])
    assert kg.check(report, source)["resources"][0]["state"] == "present"
    # ... and a file that holds the number instead is not the resource the rule makes.
    (number,) = [d.data for d in yamlio.load_documents(text.replace("'1e3'", "1e3"), as_kubectl=True)]
    assert number["data"]["version"] == 1000.0
    assert kg.check(report, kg.FileSource([trigger, number]))["resources"][0]["state"] == "drifted"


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


def _report_of(objects: list[Obj]) -> dict[str, Any]:
    """A report whose one row generated these objects: what `write` is given, whatever a rule could make."""
    report = run(config_map(data={}), [SPACE])
    only(report).objects[:] = objects
    return report


@pytest.mark.parametrize(
    "name",
    ["..hidden", "a\x00b", "a\nb", "x" * 400, "CON", "-rf", "é\u202e", "a b", "~", "../../etc/passwd", "a/b", ".."],
)
def test_no_generated_name_or_namespace_leaves_the_output_directory(name: str, tmp_path: Path) -> None:
    # A rule cannot make such a name (the API server takes none, RTG-10); the writer is held to it all the same.
    made = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": name}}
    out = tmp_path / "out"
    written = kg.write(_report_of([made]), out, yaml.safe_dump)
    assert len(written) == 1
    for relative in written:
        assert (out / relative).resolve().is_relative_to(out.resolve())
        assert all(c.isascii() and (c.isalnum() or c in "._-/") for c in relative), relative
        assert len(Path(relative).name) <= kg.MAX_FILE_NAME + 20
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out"]


@pytest.mark.parametrize(
    ("kind", "name", "space", "said"),
    [
        ("ConfigMap", "Team_Jane Doe", "default", "no ConfigMap named"),
        ("ConfigMap", "a\x00b", "default", "no ConfigMap named"),
        ("ConfigMap", "x" * 254, "default", "no ConfigMap named"),
        ("Service", "9lives", "default", "no Service named"),
        ("Namespace", "a.b", "", "no Namespace named"),
        ("ConfigMap", "fine", "Not_A_Namespace", "no namespace is named"),
        ("ConfigMap", "", "default", "no resource named"),
    ],
)
def test_what_the_api_server_would_not_take_is_kyverno_s_error(kind: str, name: str, space: str, said: str) -> None:
    # RTG-10: Kyverno's create fails there, so nothing is generated; `kyverno apply` has no API server to say so.
    trigger = {**SPACE, "metadata": {"name": "t", "annotations": {"n": name, "s": space}}}
    gen = {"apiVersion": "v1", "kind": kind, "name": "{{request.object.metadata.annotations.n}}", "data": {}}
    if space:
        gen["namespace"] = "{{request.object.metadata.annotations.s}}"
    report = run(gen, [trigger])
    assert only(report).outcome == "error" and said in only(report).reason and only(report).objects == []
    assert kg.exit_code(report) == 1


def test_a_rule_or_policy_name_that_is_no_label_value_is_kyverno_s_error() -> None:
    made = policy(config_map(data={}))
    made["spec"]["rules"][0]["name"] = "add quota (team)"
    row = only(kg.materialize([made], kg.FileSource([SPACE])))
    assert row.outcome == "error" and "generate.kyverno.io/rule-name" in row.reason
    made = policy(config_map(data={}))
    made["metadata"]["name"] = "p" * 64
    assert "policy-name" in only(kg.materialize([made], kg.FileSource([SPACE]))).reason


def test_a_kind_in_data_other_than_the_kind_of_generate_is_kyverno_s_error() -> None:
    # Mutant M48: Kyverno posts the body to the endpoint of generate.kind, and the API server refuses it.
    row = only(run(config_map(data={"kind": "Service", "data": {"k": "v"}}), [SPACE]))
    assert row.outcome == "error" and "Service" in row.reason and row.objects == []
    same = only(run(config_map(data={"kind": "ConfigMap", "data": {"k": "v"}}), [SPACE]))
    assert same.outcome == "generated" and same.objects[0]["kind"] == "ConfigMap"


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
    each = {"list": "`[\"Made\", \"made\"]`", "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
            "name": "{{element}}", "namespace": "shop", "data": {"rules": []}}  # fmt: skip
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
    there = {"apiVersion": "v1", "kind": "ConfigMap", "data": {"k": "v"},
             "metadata": {"name": "made", "namespace": "team-a", "uid": "u", "resourceVersion": "9",
                          "creationTimestamp": "2026-01-01T00:00:00Z", "managedFields": [{"manager": "kyverno"}],
                          "labels": {"a": "b", "app.kubernetes.io/managed-by": "kyverno",
                                     "generate.kyverno.io/policy-name": "p"}}}  # fmt: skip
    report, checked = _checked(gen, [SPACE, there])  # what the API server and Kyverno put on it is not the rule's
    assert checked["resources"][0]["state"] == "present" and kg.exit_code(report, checked) == 0
    for more in ({**there, "data": {"k": "v", "more": "added"}},
                 {**there, "metadata": {**there["metadata"], "labels": {"a": "b", "extra": "x"}}}):  # fmt: skip
        report, checked = _checked(gen, [SPACE, more])  # RTG-09: what was added is said, and fails
        assert checked["resources"][0]["state"] == "additions" and kg.exit_code(report, checked) == 1
        assert checked["summary"]["additions"] == 1 and checked["summary"]["present"] == 0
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


def test_a_secret_that_is_there_is_not_called_present_for_what_it_holds_was_not_looked_at() -> None:
    # RTG-02: `present` is said of what was compared, and a Secret's contents are not.
    clone = {"apiVersion": "v1", "kind": "Secret", "name": "s", "namespace": "{{request.object.metadata.name}}",
             "synchronize": True, "clone": {"namespace": "default", "name": "s"}}  # fmt: skip
    source = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s", "namespace": "default"},
              "data": {"k": "aHVudGVyMg=="}}  # fmt: skip
    copy = {**source, "metadata": {"name": "s", "namespace": "team-a"}, "data": {"k": "b3RoZXI="}}
    report, checked = _checked(clone, [SPACE, source, copy])
    assert checked["resources"][0]["state"] == "notDetermined" and kg.exit_code(report, checked) == 5
    assert checked["summary"]["present"] == 0 and "aHVudGVyMg" not in repr((report, checked))
    report, checked = _checked(clone, [SPACE, source])
    assert checked["resources"][0]["state"] == "missing" and kg.exit_code(report, checked) == 1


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
    assert only(report).unwritten and kg.check(report, source)["resources"][0]["state"] == "notDetermined"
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
    spaces = [{"metadata": {"name": "team-a"}}, {"metadata": {"name": "default"}}]
    world = _World({"namespaces": spaces, "configmaps": [base]})
    source = kg.LiveSource(world)
    clone = {"apiVersion": "v1", "kind": "ConfigMap", "name": "base", "namespace": "{{request.object.metadata.name}}",
             "synchronize": True, "clone": {"namespace": "default", "name": "base"}}  # fmt: skip
    report = kg.materialize([policy(clone)], source)
    row, onto_itself = report["rows"]
    assert row.objects == [] and row.unwritten[0]["kind"] == "ConfigMap"  # a copy of masks is not written
    # Mutant M04: Kyverno does not clone a resource onto itself.
    assert (onto_itself.trigger, onto_itself.outcome, onto_itself.unwritten) == ("Namespace/default", "nothing", [])
    assert kg.check(report, source)["resources"][0]["state"] == "missing"
    # RTG-02: a copy that is there is not `present`: what it holds was not compared.
    copy = {"metadata": {"name": "base", "namespace": "team-a", "labels": {"a": "b"}},
            "data": {"k": "<redacted 9 bytes>"}}  # fmt: skip
    both = kg.LiveSource(_World({"namespaces": spaces, "configmaps": [base, copy]}))
    report = kg.materialize([policy(clone)], both)
    checked = kg.check(report, both)
    assert checked["resources"][0]["state"] == "notDetermined" and kg.exit_code(report, checked) == 5
    assert checked["summary"]["present"] == 0
    # ... and one whose label, which is read, differs from the source's has drifted.
    copy["metadata"]["labels"] = {"a": "changed"}
    both = kg.LiveSource(_World({"namespaces": spaces, "configmaps": [base, copy]}))
    report = kg.materialize([policy(clone)], both)
    checked = kg.check(report, both)
    assert checked["resources"][0]["state"] == "drifted" and kg.exit_code(report, checked) == 1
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
    # A ConfigMap's data is masked whatever the rule says of it: with none in the rule it is still not compared.
    report = kg.materialize([policy(config_map(synchronize=True, data={"metadata": {"labels": {}}}))], source)
    assert kg.check(report, source)["resources"][0]["state"] == "notDetermined"
    # What is read and differs is a drift all the same.
    report = kg.materialize([policy(config_map(synchronize=True, data={"metadata": {"labels": {"a": "b"}}}))], source)
    assert kg.check(report, source)["resources"][0]["state"] == "drifted"


def test_when_kyverno_generates_and_what_it_deletes_are_notes_on_the_rule() -> None:
    plain = run(config_map(synchronize=True, data={}), [SPACE])["rules"][0]
    assert not plain["generateExisting"] and len(plain["notes"]) == 2
    made = policy(config_map(synchronize=True, orphanDownstreamOnPolicyDelete=True, data={}))
    made["spec"]["generateExisting"] = True  # the older place for it, which the library still uses
    said = kg.materialize([made], kg.FileSource([SPACE]))["rules"][0]
    assert said["generateExisting"] and said["orphanDownstreamOnPolicyDelete"]
    assert len(said["notes"]) == 1 and "request.operation" in said["notes"][0]  # RTG-13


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


# -- the findings of the review of G658 (RTG-01 .. RTG-17), each held by name ------------------------------------------


def test_a_map_element_of_a_foreach_keeps_the_whole_numbers_of_the_trigger() -> None:
    # RTG-01, mutant M01: the controller puts a map or a list into the context as it is, int64 and all, and a
    # number alone through JSON. An integer of Go equals no number of JMESPath.
    context = kv.read({"request": {"object": {"ports": [{"containerPort": 80}], "n": [5]}}}, whole=True)
    (port,) = kv.elements("request.object.ports", context)
    with_port = kg.element_context(context, port, 0)
    assert kv.search("element.containerPort == `80`", with_port) is False
    assert kv.search("element.containerPort < `1024`", with_port) is None
    (five,) = kv.elements("request.object.n", context)
    assert kv.search("element == `5`", kg.element_context(context, five, 0)) is True
    # Kyverno's command line holds a float there and its controller an integer: the rule is not followed.
    each = {
        "list": "request.object.spec.ports",
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "name": "p-{{element.name}}",
        "namespace": "shop",
        "data": {"data": {"low": "{{ to_string(element.containerPort < `1024`) }}"}},
    }
    web = {**WEB, "spec": {"ports": [{"name": "c", "containerPort": 80}]}}
    row = only(run({"foreach": [each]}, [web], ["Deployment"]))
    assert row.outcome == "refused" and "integer" in row.reason and row.objects == []
    # A number that is no whole number is a float to both, and the rule is followed.
    web = {**WEB, "spec": {"ports": [{"name": "c", "containerPort": 80.5}]}}
    assert only(run({"foreach": [each]}, [web], ["Deployment"])).objects[0]["data"] == {"low": "true"}


def test_a_foreach_that_makes_one_resource_twice_is_refused_where_the_order_decides() -> None:
    # RTG-07, mutant M02: under synchronize Kyverno leaves the first when the two are the same quantity or
    # duration and writes the second otherwise; that is not followed. Without synchronize the first stays.
    each = {"list": '`["1000m", "1"]`', "apiVersion": "v1", "kind": "ConfigMap", "name": "same", "namespace": "shop",
            "data": {"data": {"v": "{{element}}"}}}  # fmt: skip
    row = only(run({"foreach": [each], "synchronize": True}, [WEB], ["Deployment"]))
    assert row.outcome == "refused" and "twice" in row.reason and row.objects == []
    row = only(run({"foreach": [each]}, [WEB], ["Deployment"]))
    assert [o["data"] for o in row.objects] == [{"v": "1000m"}]
    twice = {**each, "list": '`["a", "a"]`'}
    row = only(run({"foreach": [twice], "synchronize": True}, [WEB], ["Deployment"]))
    assert [o["data"] for o in row.objects] == [{"v": "a"}]


DENY: Obj = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "name": "default-deny",
             "namespace": "{{request.object.metadata.name}}", "synchronize": True,
             "data": {"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}}  # fmt: skip


def _deny(spec: Obj) -> Obj:
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny", "namespace": "team-a"}, "spec": spec}  # fmt: skip


def test_an_empty_selector_in_the_rule_is_not_met_by_a_narrower_one_nor_a_deny_by_one_with_an_allow() -> None:
    # RTG-03, RTG-09: `{}` selects everything, and a rule added to a default-deny makes it deny nothing.
    report, checked = _checked(DENY, [SPACE, _deny({"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})])
    assert checked["resources"][0]["state"] == "present" and kg.exit_code(report, checked) == 0
    narrowed = _deny({"podSelector": {"matchLabels": {"app": "only-this-one"}}, "policyTypes": ["Ingress", "Egress"]})
    allowed = _deny({"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [{}], "egress": [{}]})
    for there, where in ((narrowed, "spec.podSelector"), (allowed, "spec.ingress")):
        report, checked = _checked(DENY, [SPACE, there])
        found = checked["resources"][0]
        assert found["state"] == "additions" and where in found["reason"], found
        assert kg.exit_code(report, checked) == 1 and checked["summary"]["present"] == 0
    shorter = _deny({"podSelector": {}, "policyTypes": ["Ingress"]})
    assert _checked(DENY, [SPACE, shorter])[1]["resources"][0]["state"] == "drifted"


def test_the_check_takes_two_writings_of_one_quantity_for_the_same_and_two_numbers_for_two() -> None:
    # RTG-15, mutant M06: Kyverno's synchronize compares texts as quantities and durations first.
    quota = {"apiVersion": "v1", "kind": "ResourceQuota", "name": "q", "namespace": "{{request.object.metadata.name}}",
             "synchronize": True, "data": {"spec": {"hard": {"cpu": "1", "memory": "1Gi", "pods": 10}}}}  # fmt: skip

    def there(hard: Obj) -> Obj:
        return {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q", "namespace": "team-a"},
                "spec": {"hard": hard}}  # fmt: skip

    report, checked = _checked(quota, [SPACE, there({"cpu": "1000m", "memory": "1024Mi", "pods": 10})])
    assert checked["resources"][0]["state"] == "present" and kg.exit_code(report, checked) == 0
    for hard, where in (({"cpu": "1000m", "memory": "1024Mi", "pods": 11}, "spec.hard.pods"),
                        ({"cpu": "2", "memory": "1Gi", "pods": 10}, "spec.hard.cpu"),
                        ({"cpu": "1", "memory": "1Gi", "pods": 10.5}, "spec.hard.pods")):  # fmt: skip
        found = _checked(quota, [SPACE, there(hard)])[1]["resources"][0]
        assert found["state"] == "drifted" and where in found["reason"], found


def test_from_a_file_a_namespace_has_its_name_label_and_a_default_of_the_api_server_is_not_determined() -> None:
    # RTG-05: the API server labels every Namespace with its name, and sets what a Pod's file leaves out.
    system = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system"}}
    expression = {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-system", "kube-public"]}
    made = policy(DENY)
    made["spec"]["rules"][0]["match"] = {
        "any": [{"resources": {"kinds": ["Namespace"], "selector": {"matchExpressions": [expression]}}}]
    }
    report = kg.materialize([made], kg.FileSource([system, SPACE]))
    assert [(r.trigger, r.outcome) for r in report["rows"]] == [("Namespace/team-a", "generated")]
    made["spec"]["rules"][0]["match"] = {
        "any": [
            {
                "resources": {
                    "kinds": ["Namespace"],
                    "selector": {"matchLabels": {"kubernetes.io/metadata.name": "team-a"}},
                }
            }
        ]
    }
    assert [r.trigger for r in kg.materialize([made], kg.FileSource([system, SPACE]))["rows"]] == ["Namespace/team-a"]
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "shop"},
           "spec": {"containers": [{"name": "c", "image": "nginx"}]}}  # fmt: skip
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "m", "namespace": "shop",
           "data": {"data": {"sa": "{{ request.object.spec.serviceAccountName || 'none' }}"}}}  # fmt: skip
    row = only(run(gen, [pod], ["Pod"]))
    assert row.outcome == "refused" and "serviceAccountName" in row.reason and "API server" in row.reason
    named = {**pod, "spec": {**pod["spec"], "serviceAccountName": "builder"}}
    assert only(run(gen, [named], ["Pod"])).objects[0]["data"] == {"sa": "builder"}
    image = {**gen, "data": {"data": {"i": "{{ request.object.spec.containers[0].image }}"}}}
    assert only(run(image, [pod], ["Pod"])).objects[0]["data"] == {"i": "nginx"}  # what the file holds is read
    whole = {**gen, "data": {"data": {"c": "{{ to_string(request.object.spec.containers) }}"}}}
    assert only(run(whole, [pod], ["Pod"])).outcome == "refused"  # the list as a whole is not what the server holds


def test_a_status_written_in_a_file_is_not_the_status_of_the_cluster() -> None:
    # Mutant M30.
    space = {**SPACE, "status": {"phase": "Active"}}
    for read in ("{{request.object.status.phase}}", "{{request.object.status.nope || 'x'}}"):
        row = only(run(config_map(data={"data": {"a": read}}), [space]))
        assert row.outcome == "refused" and "status" in row.reason, read


def test_a_mask_of_the_read_of_a_cluster_is_no_value_and_what_holds_one_is_not_used_whole() -> None:
    # RTG-06: the read masks inside a text (`--password=***`) and a named variable (`***`).
    web = {
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "c",
                            "image": "nginx",
                            "args": ["--password=***", "--port=80"],
                            "env": [{"name": "DB_PASSWORD", "value": "***"}, {"name": "PLAIN", "value": "visible"}],
                        }
                    ]
                }
            }
        },
    }
    source = kg.LiveSource(_World({"namespaces": [{"metadata": {"name": "shop"}}], "deployments": [web]}))
    containers = "request.object.spec.template.spec.containers"

    def reads(expression: str) -> kg.Row:
        gen = {"apiVersion": "v1", "kind": "ServiceAccount", "name": "m", "namespace": "shop",
               "data": {"metadata": {"annotations": {"v": "{{ " + expression + " }}"}}}}  # fmt: skip
        return only(kg.materialize([policy(gen, ["Deployment"])], source))

    for hidden in (
        f"{containers}[0].args[0]",
        f"{containers}[0].args[1]",
        f"{containers}[0].env[0].value",
        f"to_string({containers})",
        f"{containers}[0]",
        f"to_string({containers}[0].env)",
        "to_string(request.object.spec)",
        f"{containers}[*].args[]",
        f"length({containers}[0].args)",
    ):
        row = reads(hidden)
        assert row.outcome == "refused" and row.objects == [], (hidden, row)
        assert "***" not in repr(row.objects)
    counted = reads(f"to_string(length({containers}[0].env))")  # a mask takes the place of a value and not of an entry
    assert counted.objects[0]["metadata"]["annotations"]["v"] == "2"
    assert reads(f"{containers}[0].image").objects[0]["metadata"]["annotations"] == {"v": "nginx"}
    assert reads(f"{containers}[0].env[1].value").objects[0]["metadata"]["annotations"] == {"v": "visible"}
    assert reads(f"{containers}[*].image | [0]").objects[0]["metadata"]["annotations"] == {"v": "nginx"}
    each = {"list": containers, "apiVersion": "v1", "kind": "ServiceAccount", "name": "sa-{{element.name}}",
            "namespace": "shop", "data": {"metadata": {"annotations": {"v": "{{ to_string(element) }}"}}}}  # fmt: skip
    row = only(kg.materialize([policy({"foreach": [each]}, ["Deployment"])], source))
    assert row.outcome == "refused" and row.objects == []  # the marks are not lost on the way into a foreach


def test_in_a_cluster_a_namespace_that_is_gone_or_going_takes_nothing_new() -> None:
    # RTG-10: Kyverno's create is refused there.
    going = {"metadata": {"name": "team-a", "deletionTimestamp": "2026-01-01T00:00:00Z"}}
    source = kg.LiveSource(_World({"namespaces": [going], "serviceaccounts": []}))
    account = {"apiVersion": "v1", "kind": "ServiceAccount", "name": "made", "data": {}}
    row = only(kg.materialize([policy({**account, "namespace": "{{request.object.metadata.name}}"})], source))
    assert row.outcome == "error" and "being deleted" in row.reason and row.objects == []
    source = kg.LiveSource(_World({"namespaces": [{"metadata": {"name": "team-a"}}], "serviceaccounts": []}))
    report = kg.materialize([policy({**account, "namespace": "gone"})], source)
    assert only(report).outcome == "error" and "not there" in only(report).reason and kg.exit_code(report) == 1


def test_a_trigger_that_is_itself_generated_and_the_operation_are_not_known_under_generate_existing() -> None:
    # RTG-13: generateExisting goes through every trigger there is, whoever made it, and with no operation.
    gen = {"apiVersion": "v1", "kind": "ConfigMap", "name": "gen-{{request.object.metadata.name}}",
           "namespace": "default", "generateExisting": True,
           "data": {"data": {"of": "{{request.object.metadata.name}}"}}}  # fmt: skip
    made = only(run(gen, [BASE], ["ConfigMap"])).objects[0]
    again = run(gen, [BASE, made], ["ConfigMap"])
    assert [(r.trigger, r.outcome) for r in again["rows"]] == [
        ("ConfigMap/default/base", "generated"), ("ConfigMap/default/gen-base", "refused")]  # fmt: skip
    assert kg.exit_code(again) == 5
    reads = config_map(generateExisting=True, data={"data": {"o": "{{request.operation}}"}})
    row = only(run(reads, [SPACE]))
    assert row.outcome == "refused" and "request.operation" in row.reason
    assert only(run(config_map(data={"data": {"o": "{{request.operation}}"}}), [SPACE])).objects[0]["data"] == {
        "o": "CREATE"
    }


def test_a_policy_exception_among_the_files_is_not_passed_over() -> None:
    # RTG-14: whether Kyverno heeds exceptions is its configuration, which no file here says.
    exception = {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "x", "namespace": "k"},
                 "spec": {"exceptions": [{"policyName": "p", "ruleNames": ["r"]}],
                          "match": {"any": [{"resources": {"kinds": ["Namespace"]}}]}}}  # fmt: skip
    report = kg.materialize([policy(config_map(data={})), exception], kg.FileSource([SPACE]))
    assert report["summary"]["rulesRefused"] == 1 and report["summary"]["objects"] == 0
    assert "PolicyException" in report["rules"][0]["refused"] and kg.exit_code(report) == 5
    other = {**exception, "spec": {**exception["spec"], "exceptions": [{"policyName": "q", "ruleNames": ["r"]}]}}
    report = kg.materialize([policy(config_map(data={})), other], kg.FileSource([SPACE]))
    assert report["summary"]["objects"] == 1 and kg.exit_code(report) == 0  # it names another policy


def test_an_exception_that_is_given_takes_its_triggers_out_of_the_rule() -> None:
    def exception(name: str = "x", **spec: Any) -> Obj:
        return {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": name, "namespace": "k"},
                "spec": {"exceptions": [{"policyName": "p", "ruleNames": ["r"]}],
                         "match": {"any": [{"resources": {"kinds": ["Namespace"], "names": ["team-*"]}}]},
                         **spec}}  # fmt: skip

    def made(*given: Obj, beside: tuple[Obj, ...] = ()) -> Obj:
        return kg.materialize([policy(config_map(data={}), context=[{"name": "own", "variable": {"value": "x"}}]),
                               *beside], kg.FileSource([SPACE]), kg.Options(exceptions=given))  # fmt: skip

    assert only(made()).outcome == "generated"
    row = only(made(exception()))
    assert row.outcome == "nothing" and "PolicyException k/x" in row.reason
    # One that is given and lies among the policies too is followed, and another one there still stops the rule.
    assert only(made(exception(), beside=(exception(),))).outcome == "nothing"
    assert only(made(exception(), beside=(exception("other"),))).outcome == "refused"
    # Its conditions: held, not held, and with an error, which means that it does not apply. Kyverno asks before it
    # reads the context of the rule, so an entry of the rule is no variable here.
    for key, value, outcome in (
        ("{{ request.object.metadata.labels.env }}", "dev", "nothing"),
        ("{{ request.object.metadata.labels.env }}", "prod", "generated"),
        ("{{ request.object.metadata.labels.gone }}", "dev", "generated"),
        ("{{ own }}", "x", "generated"),
    ):
        held = exception(conditions={"all": [{"key": key, "operator": "Equals", "value": value}]})
        assert only(made(held)).outcome == outcome, (key, value)
    who = exception(match={"any": [{"subjects": [{"kind": "User", "name": "eve"}]}]}, background=False)
    assert only(made(who)).outcome == "refused"
    broken = exception(match={"any": [{"resources": {"kinds": "Namespace"}}]})
    assert only(made(broken)).outcome == "refused" and "does not take" in only(made(broken)).reason


def test_generate_existing_of_the_rule_is_what_counts_and_the_policy_s_only_without_it() -> None:
    asks = config_map(data={"data": {"op": "{{ request.operation }}"}})
    for on_rule, on_policy, outcome in ((None, True, "refused"), (True, None, "refused"), (False, True, "generated"),
                                        (None, None, "generated")):  # fmt: skip
        p = policy({**asks, **({} if on_rule is None else {"generateExisting": on_rule})})
        if on_policy is not None:
            p["spec"]["generateExisting"] = on_policy
        assert only(kg.materialize([p], kg.FileSource([SPACE]))).outcome == outcome, (on_rule, on_policy)


def test_a_namespace_kyverno_is_told_to_leave_alone_generates_nothing() -> None:
    # Mutant M23.
    gen = config_map(namespace="shop", data={})
    left = run(gen, [WEB], ["Deployment"], options=kg.Options(skip_namespaces=("shop",)))
    assert (only(left).outcome, only(left).objects) == ("nothing", []) and "leave alone" in only(left).reason
    assert only(run(gen, [WEB], ["Deployment"], options=kg.Options(skip_namespaces=("other",)))).objects


def test_labels_of_kyverno_s_own_in_the_rule_are_not_carried_without_the_flag() -> None:
    # Mutant M34: Kyverno overwrites them with its own, so the rule's values are nobody's.
    labels = {"mine": "yes", "generate.kyverno.io/policy-name": "x", "app.kubernetes.io/managed-by": "me"}
    row = only(run(config_map(data={"metadata": {"labels": labels}}), [SPACE]))
    assert row.objects[0]["metadata"]["labels"] == {"mine": "yes"}


def test_preconditions_kyverno_fails_on_are_its_error_and_not_nothing_to_do() -> None:
    # Mutant M35.
    pre = {"all": [{"key": "{{request.object.metadata.labels.nope}}", "operator": "Equals", "value": "x"}]}
    report = run(config_map(data={}), [SPACE], preconditions=pre)
    assert only(report).outcome == "error" and "preconditions" in only(report).reason
    assert report["summary"]["nothing"] == 0 and kg.exit_code(report) == 1


def test_a_path_that_leaves_the_output_directory_through_a_linked_directory_is_refused(tmp_path: Path) -> None:
    # Mutant M16: the file is not there yet, so only the look at the path itself can refuse it.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    (out / "team-a").symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(ValueError, match="through a link"):
        kg.write(run(config_map(data={}), [SPACE]), out, yaml.safe_dump)
    assert list(elsewhere.iterdir()) == []


# -- a document that is no object, and a namespace no file gives -----------------------------------------------------


def test_a_document_that_is_no_object_is_said_and_leaves_no_clean_run() -> None:
    odd: list[Any] = [
        [SPACE], "text", {"apiVersion": "v1", "Kind": "Namespace", "metadata": {"name": "typo"}},
        {"apiVersion": "v1", "kind": "Namespace"}, {"apiVersion": "v1", "kind": "Namespace", "metadata": {}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": 0}},
        {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": ["x"]}},
    ]  # fmt: skip
    report = kg.materialize([policy(config_map(data={}))], kg.FileSource([SPACE, *odd]))
    assert only(report).outcome == "generated"
    assert len(report["unread"]) == 7 and "document 2 of the manifests is no object: it is a list" in report["unread"]
    assert kg.exit_code(report) == 5


def test_an_object_whose_name_the_server_makes_up_is_a_trigger_of_no_known_name() -> None:
    nameless: Obj = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"generateName": "team-"}}
    row = only(run({**config_map(data={}), "namespace": "shop"}, [nameless]))
    assert (row.outcome, row.trigger) == ("generated", "Namespace/team-*")
    row = only(run(config_map(data={}), [nameless]))
    assert row.outcome == "refused" and "which the API server makes up" in row.reason


def test_a_custom_object_without_a_namespace_is_read_by_the_scope_of_its_kind() -> None:
    probe: Obj = {"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": {"name": "x"}}

    def crd(scope: str) -> Obj:
        return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                "metadata": {"name": "probes.kn.test"},
                "spec": {"group": "kn.test", "scope": scope,
                         "names": {"kind": "Probe", "plural": "probes"}}}  # fmt: skip

    asks = {**config_map(data={"data": {"in": "{{ request.namespace }}"}}), "namespace": "shop"}
    plain = {**config_map(data={}), "namespace": "shop"}

    def said(gen: Obj, *beside: Obj, namespace: str = "") -> kg.Row:
        return only(kg.materialize([policy(gen, ["Probe"])], kg.FileSource([probe, *beside], namespace)))

    # Nothing says whether a Probe is of a namespace: an answer where it makes no difference, and else none.
    assert said(plain).outcome == "generated"
    assert said(asks).outcome == "refused" and "CustomResourceDefinition" in said(asks).reason
    assert said(asks, crd("Cluster")).objects[0]["data"] == {"in": ""}
    assert "say which with -n" in said(asks, crd("Namespaced")).reason
    assert said(asks, crd("Namespaced"), namespace="team-a").objects[0]["data"] == {"in": "team-a"}
    assert said(asks, crd("Cluster"), namespace="team-a").objects[0]["data"] == {"in": ""}
