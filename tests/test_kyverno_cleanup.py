"""Kyverno's cleanup policies and its TTL label as a dry run, and the two commands of G658 from end to end."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import kyverno_cleanup as kcl
from kube_noob import kyverno_generate as kg
from kube_noob.cli import main

Obj = dict[str, Any]
NOW = "2026-01-01T12:00:00Z"
#: The two cleanup policies of kyverno/policies (release-1.19), as they are written there.
BARE_PODS: Obj = {
    "apiVersion": "kyverno.io/v2", "kind": "ClusterCleanupPolicy", "metadata": {"name": "clean-bare-pods"},
    "spec": {"match": {"any": [{"resources": {"kinds": ["Pod"]}}]}, "schedule": "*/5 * * * *",
             "conditions": {"all": [{"key": "{{ target.metadata.ownerReferences[] || `[]` }}", "operator": "Equals",
                                     "value": []}]}},
}  # fmt: skip
EMPTY_SETS: Obj = {
    "apiVersion": "kyverno.io/v2", "kind": "ClusterCleanupPolicy", "metadata": {"name": "cleanup-empty-replicasets"},
    "spec": {"match": {"any": [{"resources": {"kinds": ["ReplicaSet"]}}]},
             "exclude": {"any": [{"resources": {"namespaces": ["kube-system"]}}]}, "schedule": "*/1 * * * *",
             "conditions": {"all": [
                 {"key": "{{ target.spec.replicas }}", "operator": "Equals", "value": 0},
                 {"key": "{{ time_diff('{{target.metadata.creationTimestamp}}','{{ time_now_utc() }}') }}",
                  "operator": "GreaterThan", "value": "0h0m30s"}]}},
}  # fmt: skip


def pod(name: str, **meta: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "a", **meta}}


def replica_set(name: str, replicas: int, made: str | None, namespace: str = "a") -> Obj:
    meta = {"name": name, "namespace": namespace, **({"creationTimestamp": made} if made else {})}
    return {"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": meta, "spec": {"replicas": replicas}}


def answers(policies: list[Obj], objects: list[Obj], now: str | None = NOW, **more: Any) -> dict[str, tuple[str, str]]:
    report = kcl.dry_run(policies, kg.FileSource(objects), now, **more)
    return {row.object: (row.outcome, row.reason) for row in report["rows"]}


def test_the_library_s_bare_pods_policy_deletes_the_pod_nobody_owns() -> None:
    owned = pod("owned", ownerReferences=[{"kind": "ReplicaSet", "name": "x"}])
    said = answers([BARE_PODS], [pod("bare"), owned, replica_set("rs", 0, None)])
    assert said == {"Pod/a/bare": ("delete", ""), "Pod/a/owned": ("keep", "the conditions do not hold")}


def test_the_library_s_empty_replicasets_policy_goes_by_replicas_age_and_namespace() -> None:
    objects = [
        replica_set("old", 0, "2026-01-01T00:00:00Z"), replica_set("new", 0, "2026-01-01T11:59:50Z"),
        replica_set("busy", 2, "2026-01-01T00:00:00Z"), replica_set("sys", 0, "2026-01-01T00:00:00Z", "kube-system"),
    ]  # fmt: skip
    said = answers([EMPTY_SETS], objects)
    assert {k: v[0] for k, v in said.items()} == {
        "ReplicaSet/a/old": "delete", "ReplicaSet/a/new": "keep", "ReplicaSet/a/busy": "keep"}  # fmt: skip


def test_an_age_the_file_does_not_hold_and_a_time_nobody_gave_are_not_determined() -> None:
    said = answers([EMPTY_SETS], [replica_set("undated", 0, None)])
    assert said["ReplicaSet/a/undated"][0] == "refused" and "creationTimestamp" in said["ReplicaSet/a/undated"][1]
    said = answers([EMPTY_SETS], [replica_set("old", 0, "2026-01-01T00:00:00Z")], now=None)
    assert said["ReplicaSet/a/old"][0] == "refused" and "time of the run" in said["ReplicaSet/a/old"][1]


def test_a_condition_kyverno_fails_on_keeps_the_object_and_is_an_error() -> None:
    broken = {**BARE_PODS, "spec": {**BARE_PODS["spec"], "conditions": {"all": [
        {"key": "{{ target.metadata.labels.team }}", "operator": "Equals", "value": "x"}]}}}  # fmt: skip
    report = kcl.dry_run([broken], kg.FileSource([pod("bare")]), NOW)
    assert report["rows"][0].outcome == "error" and kcl.exit_code(report) == 1


def test_all_is_asked_before_any_and_no_conditions_at_all_delete_what_matches() -> None:
    yes = {"key": "a", "operator": "Equals", "value": "a"}
    no = {"key": "a", "operator": "Equals", "value": "b"}
    fails = {"key": "{{ target.nope }}", "operator": "Equals", "value": "b"}

    def with_conditions(conditions: Any) -> str:
        spec = {k: v for k, v in BARE_PODS["spec"].items() if k != "conditions"}
        if conditions is not None:
            spec["conditions"] = conditions
        return answers([{**BARE_PODS, "spec": spec}], [pod("p")])["Pod/a/p"][0]

    assert with_conditions(None) == "delete"
    assert with_conditions({"all": [no], "any": [fails]}) == "keep"  # all says no before any is asked
    assert with_conditions({"all": [yes], "any": [no, yes]}) == "delete"
    assert with_conditions({"all": [yes], "any": [no]}) == "keep"
    assert with_conditions({"all": [yes], "any": []}) == "delete"


def test_a_namespaced_cleanup_policy_looks_at_its_own_namespace_only() -> None:
    mine = {**BARE_PODS, "kind": "CleanupPolicy", "metadata": {"name": "p", "namespace": "a"}}
    said = answers([mine], [pod("here"), {**pod("there"), "metadata": {"name": "there", "namespace": "b"}}])
    assert list(said) == ["Pod/a/here"]


@pytest.mark.parametrize(
    ("spec", "word"),
    [
        ({"context": [{"name": "c", "globalReference": {"name": "x"}}]}, "globalReference"),
        ({"context": [{"name": "c", "variable": {"jmesPath": "target.metadata.name"}}]}, "for the first object"),
        ({"context": [{"name": "c", "apiCall": {"urlPath": "/api/v1/namespaces/{{ request.namespace }}"}}]}, "request"),
        ({"context": [{"name": "c", "variable": {"value": 1}}, {"name": "c", "variable": {"value": 1}}]}, "two"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"], "operations": ["DELETE"]}}]}}, "operations"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"]}, "subjects": [{"kind": "User", "name": "x"}]}]}}, "who"),
        ({"exclude": {"resources": {"namespaces": ["kube-system"]}}}, "exclude"),
    ],
)
def test_what_is_not_followed_in_a_cleanup_policy_is_not_determined(spec: Obj, word: str) -> None:
    report = kcl.dry_run([{**BARE_PODS, "spec": {**BARE_PODS["spec"], **spec}}], kg.FileSource([pod("bare")]), NOW)
    assert word in report["policies"][0]["refused"]
    assert not [r for r in report["rows"] if r.outcome != "refused"]


def test_a_condition_on_the_age_of_an_object_is_measured_up_to_the_time_of_the_run() -> None:
    old = {"key": "{{ time_since('', '{{ target.metadata.creationTimestamp }}', '') }}"}
    objects = [
        pod(n, creationTimestamp=made)
        for n, made in (
            ("old", "2025-12-30T00:00:00Z"),
            ("new", "2026-01-01T11:00:00Z"),
            ("edge", "2025-12-31T12:00:00Z"),
        )
    ]
    objects.append(pod("undated"))

    def said(operator: str) -> Obj:
        spec = {**BARE_PODS["spec"], "conditions": {"any": [{**old, "operator": operator, "value": "24h"}]}}
        return {k.rpartition("/")[2]: v[0] for k, v in answers([{**BARE_PODS, "spec": spec}], objects).items()}

    # Kyverno's clock runs on inside the second: at its beginning the object on the edge is not older than a day yet.
    assert said("GreaterThan") == {"old": "delete", "new": "keep", "edge": "refused", "undated": "refused"}
    assert said("GreaterThanOrEquals")["edge"] == "delete" and said("LessThan")["edge"] == "keep"


def test_the_context_of_a_cleanup_policy_is_answered_by_what_is_there() -> None:
    kept = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "keep", "namespace": "a"},
            "data": {"names": "api,db"}}  # fmt: skip
    spec = {
        **BARE_PODS["spec"],
        "context": [{"name": "k", "configMap": {"name": "keep", "namespace": "a"}},
                    {"name": "names", "variable": {"jmesPath": "split(k.data.names, ',')"}}],
        "conditions": {"all": [{"key": "{{ target.metadata.name }}", "operator": "AnyNotIn", "value": "{{ names }}"}]},
    }  # fmt: skip
    policy = {**BARE_PODS, "spec": spec}
    pods = [pod("api"), pod("tmp")]
    assert {k: v[0] for k, v in answers([policy], [*pods, kept]).items()} == {
        "Pod/a/api": "keep",
        "Pod/a/tmp": "delete",
    }
    # A ConfigMap that is not among the files may be in the cluster; said to be all there is, Kyverno has an error.
    rows = kcl.dry_run([policy], kg.FileSource(pods), NOW)["rows"]
    assert {r.outcome for r in rows} == {"refused"}
    rows = kcl.dry_run([policy], kg.FileSource(pods), NOW, complete=True)["rows"]
    assert {r.outcome for r in rows} == {"error"} and "not found" in rows[0].reason


def test_the_ttl_label_is_a_duration_from_when_the_object_was_made_or_a_date() -> None:
    def labelled(name: str, ttl: str, made: str | None = "2026-01-01T00:00:00Z") -> Obj:
        meta = {"labels": {kcl.TTL_LABEL: ttl}, **({"creationTimestamp": made} if made else {})}
        return pod(name, **meta)

    objects = [labelled("hour", "1h"), labelled("day", "24h"), labelled("date-past", "2025-12-31"),
               labelled("date-later", "2026-01-02"), labelled("stamp", "2026-01-01T115959Z"),
               labelled("days", "2d"), labelled("undated", "1h", None), labelled("word", "soon")]  # fmt: skip
    said = {k: v[0] for k, v in answers([], objects).items()}
    assert said == {"Pod/a/hour": "delete", "Pod/a/day": "keep", "Pod/a/date-past": "delete",
                    "Pod/a/date-later": "keep", "Pod/a/stamp": "delete", "Pod/a/days": "refused",
                    "Pod/a/undated": "refused", "Pod/a/word": "refused"}  # fmt: skip


def test_a_namespace_kyverno_is_told_to_leave_alone_is_kept() -> None:
    said = answers([BARE_PODS], [pod("bare")], skip_namespaces=("a",))
    assert said["Pod/a/bare"][0] == "keep"


# -- the two commands --------------------------------------------------------------------------------------------------

GENERATE: Obj = {
    "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "add-networkpolicy"},
    "spec": {"rules": [{"name": "default-deny", "match": {"any": [{"resources": {"kinds": ["Namespace"]}}]},
                        "generate": {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                                     "name": "default-deny", "namespace": "{{request.object.metadata.name}}",
                                     "synchronize": True,
                                     "data": {"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}}}]},
}  # fmt: skip


def _files(tmp_path: Path, policies: list[Obj], objects: list[Obj]) -> tuple[str, str]:
    p, f = tmp_path / "policies.yaml", tmp_path / "manifests.yaml"
    p.write_text(yaml.safe_dump_all(policies), encoding="utf-8")
    f.write_text(yaml.safe_dump_all(objects), encoding="utf-8")
    return str(p), str(f)


def test_materialize_writes_one_file_for_each_resource_and_applies_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}}
    p, f = _files(tmp_path, [GENERATE], [space])
    out = tmp_path / "generated"
    assert main(["policy", "materialize", "-p", p, "-f", f, "-o", str(out)]) == 0
    written = yaml.safe_load((out / "team-a" / "networkpolicy-default-deny.yaml").read_text(encoding="utf-8"))
    assert written["metadata"] == {"name": "default-deny", "namespace": "team-a"}
    assert "nothing is applied" in capsys.readouterr().out
    assert main(["policy", "materialize", "-p", p, "-f", f, "-o", str(out)]) == 2  # nothing is overwritten


def test_materialize_check_exits_1_on_what_is_missing_and_0_once_it_is_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}}
    p, f = _files(tmp_path, [GENERATE], [space])
    assert main(["--format", "json", "policy", "materialize", "-p", p, "-f", f, "--check"]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["summary"]["missing"] == 1 and body["resources"][0]["state"] == "missing"
    made = body["triggers"][0]["objects"][0]
    p, f = _files(tmp_path, [GENERATE], [space, made])
    assert main(["policy", "materialize", "-p", p, "-f", f, "--check"]) == 0
    drifted = {**made, "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}
    p, f = _files(tmp_path, [GENERATE], [space, drifted])
    assert main(["policy", "materialize", "-p", p, "-f", f, "--check"]) == 1
    assert "drifted: NetworkPolicy/team-a/default-deny" in capsys.readouterr().out


def test_materialize_exits_5_where_a_rule_is_not_followed_and_2_without_a_rule(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An entry that no expression names is never fetched, by Kyverno neither, so this one is named.
    rule = {**GENERATE["spec"]["rules"][0], "context": [{"name": "c", "apiCall": {"urlPath": "/api"}}],
            "preconditions": {"all": [{"key": "{{ c }}", "operator": "Equals", "value": "x"}]}}  # fmt: skip
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}}
    p, f = _files(tmp_path, [{**GENERATE, "spec": {"rules": [rule]}}], [space])
    assert main(["policy", "materialize", "-p", p, "-f", f]) == 5
    assert "a call of /api" in capsys.readouterr().err
    p, f = _files(tmp_path, [BARE_PODS], [space])
    assert main(["policy", "materialize", "-p", p, "-f", f]) == 2
    assert main(["policy", "materialize", "-p", p]) == 2  # neither files nor a cluster


def test_a_file_is_read_as_kubectl_and_kyverno_read_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Without quotes `n` is false and `08` the number 8 to Kubernetes; `kyverno apply -o` writes the same three lines.
    p = tmp_path / "p.yaml"
    p.write_text(
        "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nspec:\n  rules:\n  - name: r\n"
        "    match: {any: [{resources: {kinds: [Namespace]}}]}\n    generate:\n      apiVersion: v1\n"
        "      kind: ConfigMap\n      name: m\n      namespace: '{{request.object.metadata.name}}'\n"
        "      data:\n        data:\n          d: '{{request.object.metadata.annotations.debug}}'\n"
        "          lit: n\n          q: 'n'\n          b: 08\n",
        encoding="utf-8",
    )
    f = tmp_path / "m.yaml"
    f.write_text(
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: team-a\n  annotations:\n    debug: n\n", encoding="utf-8"
    )
    assert main(["policy", "materialize", "-p", str(p), "-f", str(f)]) == 0
    out = capsys.readouterr().out
    assert "  d: false\n" in out and "  lit: false\n" in out and "  q: 'n'\n" in out and "  b: 8\n" in out


def test_cleanup_says_what_a_run_would_delete_and_deletes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    owned = pod("owned", ownerReferences=[{"kind": "ReplicaSet", "name": "x"}])
    p, f = _files(tmp_path, [BARE_PODS], [pod("bare"), owned])
    before = Path(f).read_text(encoding="utf-8")
    assert main(["policy", "cleanup", "-p", p, "-f", f, "--at", NOW]) == 0
    said = capsys.readouterr().out
    assert "would delete: Pod/a/bare" in said and "keeps: Pod/a/owned" in said and "Nothing is deleted" in said
    assert Path(f).read_text(encoding="utf-8") == before
    assert main(["--format", "json", "policy", "cleanup", "-p", p, "-f", f, "--at", NOW]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["wouldDelete"] == 1
    assert main(["policy", "cleanup", "-p", p, "-f", f, "--at", "yesterday"]) == 2


# -- the findings of the review of G658, each held by name -------------------------------------------------------------


def test_the_exit_code_is_5_for_what_is_not_determined_and_1_for_an_error_of_kyverno() -> None:
    # Mutant M18.
    undated = kcl.dry_run([EMPTY_SETS], kg.FileSource([replica_set("r", 0, None)]), NOW)
    assert undated["summary"]["notDetermined"] == 1 and kcl.exit_code(undated) == 5
    fails = {**BARE_PODS, "spec": {**BARE_PODS["spec"], "conditions": {"all": [
        {"key": "{{ target.metadata.nope }}", "operator": "Equals", "value": "x"}]}}}  # fmt: skip
    failed = kcl.dry_run([fails], kg.FileSource([pod("p")]), NOW)
    assert failed["summary"]["errors"] == 1 and kcl.exit_code(failed) == 1
    assert kcl.exit_code(kcl.dry_run([BARE_PODS], kg.FileSource([pod("bare")]), NOW)) == 0


def test_an_object_that_is_being_deleted_already_is_kept_by_the_ttl() -> None:
    # Mutant M47.
    meta = {"labels": {kcl.TTL_LABEL: "1h"}, "creationTimestamp": "2026-01-01T00:00:00Z"}
    going = pod("going", **meta, deletionTimestamp="2026-01-01T11:00:00Z")
    said = answers([], [going, pod("due", **meta)])
    assert said["Pod/a/going"] == ("keep", "it is being deleted already") and said["Pod/a/due"][0] == "delete"


def test_a_cleanup_policy_without_a_namespace_is_not_run_over_every_namespace() -> None:
    # RTG-12: applied, it lives and deletes in one namespace, the one of `kubectl -n`.
    bare = {**BARE_PODS, "kind": "CleanupPolicy", "metadata": {"name": "p"}}
    there = {**pod("there"), "metadata": {"name": "there", "namespace": "b"}}
    report = kcl.dry_run([bare], kg.FileSource([pod("here"), there]), NOW)
    assert report["rows"] == [] and "-n" in report["policies"][0]["refused"] and kcl.exit_code(report) == 5
    report = kcl.dry_run([bare], kg.FileSource([pod("here"), there]), NOW, namespace="b")
    assert [(r.object, r.outcome) for r in report["rows"]] == [("Pod/b/there", "delete")] and kcl.exit_code(report) == 0


@pytest.mark.parametrize("exclude", [{}, {"resources": {"kinds": ["Pod"]}}, []])
def test_an_exclude_that_is_there_and_is_no_any_or_all_is_not_taken_for_none(exclude: Any) -> None:
    # RTG-12: Kyverno's controller then skips every object, which is not followed here.
    report = kcl.dry_run(
        [{**BARE_PODS, "spec": {**BARE_PODS["spec"], "exclude": exclude}}], kg.FileSource([pod("p")]), NOW
    )
    assert report["rows"] == [] and "exclude" in report["policies"][0]["refused"] and kcl.exit_code(report) == 5


class _World:
    source = "a cluster in a test"

    def __init__(self, held: dict[str, list[Obj]]) -> None:
        self.held, self.unread = held, {}

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        return [o for o in self.held[resource] if namespace is None or o["metadata"].get("namespace") == namespace]


def test_in_a_cluster_the_ttl_label_is_read_where_objects_are_read_and_the_rest_is_said() -> None:
    # RTG-08: never "would delete 0" over a label nobody looked for.
    meta = {"labels": {kcl.TTL_LABEL: "1h"}, "creationTimestamp": "2026-01-01T00:00:00Z", "ownerReferences": [{}]}
    world = _World({"pods": [{"metadata": {"name": "old", "namespace": "a", **meta}}],
                    "namespaces": [{"metadata": {"name": "a"}}]})  # fmt: skip
    report = kcl.dry_run([BARE_PODS], kg.LiveSource(world), NOW)
    assert ("Pod/a/old", "delete") in {(r.object, r.outcome) for r in report["rows"] if kcl.TTL_LABEL in r.policy}
    assert any(kcl.TTL_LABEL in line and "not read" in line for line in report["unread"])
    assert report["summary"]["notDetermined"] >= 1 and kcl.exit_code(report) == 5
    quiet = kcl.dry_run([BARE_PODS], kg.LiveSource(world), NOW, ttl=False)
    assert [(r.object, r.outcome) for r in quiet["rows"]] == [("Pod/a/old", "keep")] and kcl.exit_code(quiet) == 0


def test_the_namespace_given_with_n_is_where_a_trigger_without_one_is(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Mutant M43.
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": ["ServiceAccount"]}}]},
            "generate": {"apiVersion": "v1", "kind": "ConfigMap", "name": "for-{{request.object.metadata.name}}",
                         "namespace": "{{request.namespace}}", "data": {"data": {"k": "v"}}}}  # fmt: skip
    made = {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": "p"},
        "spec": {"rules": [rule]},
    }
    account = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "builder"}}
    p, f = _files(tmp_path, [made], [account])
    assert main(["policy", "materialize", "-p", p, "-f", f]) == 5
    assert "namespace: shop" not in capsys.readouterr().out
    assert main(["policy", "materialize", "-p", p, "-f", f, "-n", "shop"]) == 0
    assert "  namespace: shop\n" in capsys.readouterr().out


def test_a_secret_that_is_generated_is_a_line_that_says_it_is_not_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Mutant M45: without the line nobody is told that one resource of the rule is in no file.
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": ["Namespace"]}}]},
            "generate": {"apiVersion": "v1", "kind": "Secret", "name": "regcred",
                         "namespace": "{{request.object.metadata.name}}",
                         "clone": {"namespace": "default", "name": "regcred"}}}  # fmt: skip
    made = {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": "p"},
        "spec": {"rules": [rule]},
    }
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}}
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "regcred", "namespace": "default"},
              "data": {"password": "aHVudGVyMg=="}}  # fmt: skip
    p, f = _files(tmp_path, [made], [space, secret])
    out = tmp_path / "out"
    assert main(["policy", "materialize", "-p", p, "-f", f, "-o", str(out)]) == 0
    said = capsys.readouterr()
    assert "1 Secret not written" in said.out + said.err and "aHVudGVyMg" not in said.out + said.err
    (note,) = [q for q in out.rglob("*") if q.is_file()]
    assert note.name == "secret-regcred.secret-not-written.txt"
    assert "aHVudGVyMg" not in note.read_text(encoding="utf-8")


def test_a_file_with_one_key_twice_and_a_file_nested_too_deep_are_refused_by_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # RTG-19: kubectl takes the last of two keys and Kyverno's command line skips the policy.
    p, _ = _files(tmp_path, [GENERATE], [])
    twice = tmp_path / "twice.yaml"
    twice.write_text(
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: a\n  labels: {a: b}\n  labels: {a: c}\n", encoding="utf-8"
    )
    assert main(["policy", "materialize", "-p", p, "-f", str(twice)]) == 2
    assert "metadata.labels is there twice" in capsys.readouterr().err
    deep = tmp_path / "deep.yaml"
    deep.write_text("a: " + "{a: " * 3000 + "1" + "}" * 3000 + "\n", encoding="utf-8")
    code = main(["policy", "materialize", "-p", p, "-f", str(deep)])
    said = capsys.readouterr().err
    assert code != 0 and "too deep" in said and "a bug in kube-noob" not in said


def test_materialize_follows_an_exception_that_is_given_and_refuses_a_policy_of_no_shape(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}}
    p, f = _files(tmp_path, [GENERATE], [space])
    name, rule = GENERATE["metadata"]["name"], GENERATE["spec"]["rules"][0]["name"]
    exception = tmp_path / "e.yaml"
    exception.write_text(
        json.dumps({
            "apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "e", "namespace": "k"},
            "spec": {"match": {"any": [{"resources": {"kinds": ["Namespace"]}}]},
                     "exceptions": [{"policyName": name, "ruleNames": [rule, "gone"]}]},
        }), encoding="utf-8")  # fmt: skip
    assert main(["policy", "materialize", "-p", p, "-f", f, "--exception", str(exception)]) == 0
    out, err = capsys.readouterr()
    assert not out.strip() and "the PolicyException k/e takes the trigger out" in err
    assert "is for the rule gone" in err
    cleanup = {"apiVersion": "kyverno.io/v2", "kind": "ClusterCleanupPolicy", "metadata": {"name": "c"},
               "spec": {"schedule": "* * * * *", "match": {"any": {"resources": {"kinds": ["Pod"]}}}}}  # fmt: skip
    p, f = _files(tmp_path, [cleanup], [space])
    assert main(["policy", "cleanup", "-p", p, "-f", f]) == 2
    assert "is none that Kyverno takes" in capsys.readouterr().err
