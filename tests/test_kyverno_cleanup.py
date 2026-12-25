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
        ({"context": [{"name": "c", "apiCall": {"urlPath": "/api"}}]}, "context"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"], "operations": ["DELETE"]}}]}}, "operations"),
        ({"match": {"any": [{"resources": {"kinds": ["Pod"]}, "subjects": [{"kind": "User", "name": "x"}]}]}}, "who"),
        ({"exclude": {"resources": {"namespaces": ["kube-system"]}}}, "exclude"),
    ],
)
def test_what_is_not_followed_in_a_cleanup_policy_is_not_determined(spec: Obj, word: str) -> None:
    report = kcl.dry_run([{**BARE_PODS, "spec": {**BARE_PODS["spec"], **spec}}], kg.FileSource([pod("bare")]), NOW)
    assert word in report["policies"][0]["refused"]
    assert not [r for r in report["rows"] if r.outcome != "refused"]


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
    rule = {**GENERATE["spec"]["rules"][0], "context": [{"name": "c", "apiCall": {"urlPath": "/api"}}]}
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "team-a"}}
    p, f = _files(tmp_path, [{**GENERATE, "spec": {"rules": [rule]}}], [space])
    assert main(["policy", "materialize", "-p", p, "-f", f]) == 5
    assert "apiCall" in capsys.readouterr().err
    p, f = _files(tmp_path, [BARE_PODS], [space])
    assert main(["policy", "materialize", "-p", p, "-f", f]) == 2
    assert main(["policy", "materialize", "-p", p]) == 2  # neither files nor a cluster


def test_a_value_kubernetes_reads_otherwise_than_this_reader_is_not_determined(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(GENERATE), encoding="utf-8")
    f = tmp_path / "m.yaml"
    f.write_text(
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: team-a\n  labels:\n    debug: n\n", encoding="utf-8"
    )
    assert main(["policy", "materialize", "-p", str(p), "-f", str(f)]) == 5
    assert "without quotes" in capsys.readouterr().err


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
