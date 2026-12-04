"""The containment verdict model: edges with their evidence, and a four-state verdict (G468).

A containment verdict says whether any path leads out of a workload's declared boundary. The model is the contract
every later containment check fills in: each path is an `Edge` carrying where it was read from and the assumptions
it rests on, and `decide` turns a set of objective results into one verdict. The product rule decides every edge
case: a path that was not followed, an objective that was not evaluated, an assumption nobody accepted and two
sources that disagree are never a pass.
"""

from __future__ import annotations

import json

import pytest

from kube_noob.containment import model as m

SRC = m.Source(kind="manifest", input_digest="a" * 64, locator="/items/0/spec")


def _edge(
    state: str = "absent",
    *,
    assumptions: tuple[str, ...] = (),
    source: m.Source = SRC,
    dst: str = "serviceaccount:shop/ci-deployer",
) -> m.Edge:
    return m.Edge(
        src="workload:shop/web",
        dst=dst,
        relation="runs-as",
        state=state,
        source=source,
        basis="rbac v1",
        assumptions=assumptions,
    )


def _obj(oid: str, *edges: m.Edge, unfollowed: tuple[str, ...] = ()) -> m.ObjectiveResult:
    return m.ObjectiveResult(objective=oid, edges=edges, unfollowed=unfollowed)


def _all_closed(**over: m.ObjectiveResult) -> list[m.ObjectiveResult]:
    # Each objective reads its own path, so the objectives are independent unless a test shares a path on purpose.
    out = {oid: _obj(oid, _edge("absent", dst=f"boundary:{oid}")) for oid in m.REQUIRED_OBJECTIVES}
    out.update(over)
    return list(out.values())


def test_every_required_objective_closed_is_contained() -> None:
    v = m.decide(_all_closed(), accepted=frozenset())
    assert v.state == "contained" and v.exit_code == 0


def test_an_edge_that_holds_is_not_contained_with_exit_1() -> None:
    v = m.decide(_all_closed(**{"RC-3": _obj("RC-3", _edge("holds"))}), accepted=frozenset())
    assert v.state == "not-contained" and v.exit_code == 1
    assert v.objective_states["RC-3"] == "not-contained"


def test_an_undetermined_edge_is_undetermined_with_exit_5_never_contained() -> None:
    v = m.decide(_all_closed(**{"RC-2": _obj("RC-2", _edge("undetermined"))}), accepted=frozenset())
    assert v.state == "undetermined" and v.exit_code == 5


def test_a_missing_required_objective_is_undetermined_and_named() -> None:
    results = [r for r in _all_closed() if r.objective != "RC-4"]
    v = m.decide(results, accepted=frozenset())
    assert v.state == "undetermined"
    assert any("RC-4" in r and "not evaluated" in r for r in v.reasons)


def test_no_objectives_at_all_is_undetermined() -> None:
    assert m.decide([], accepted=frozenset()).state == "undetermined"


def test_an_objective_with_no_edges_and_nothing_unfollowed_is_undetermined() -> None:
    """No edges means nothing was looked at, not that nothing leads out."""
    v = m.decide(_all_closed(**{"RC-1": _obj("RC-1")}), accepted=frozenset())
    assert v.objective_states["RC-1"] == "undetermined"


def test_an_unfollowed_path_is_undetermined_and_named() -> None:
    v = m.decide(
        _all_closed(**{"RC-2": _obj("RC-2", _edge("absent"), unfollowed=("token-in-env",))}), accepted=frozenset()
    )
    assert v.state == "undetermined"
    assert any("token-in-env" in r for r in v.reasons)


def test_an_unaccepted_assumption_is_undetermined_and_accepting_it_closes_the_edge() -> None:
    results = _all_closed(**{"RC-4": _obj("RC-4", _edge("absent", assumptions=("cni-enforces-networkpolicy",)))})
    assert m.decide(results, accepted=frozenset()).state == "undetermined"
    accepted = m.decide(results, accepted=frozenset({"cni-enforces-networkpolicy"}))
    assert accepted.state == "contained"
    assert accepted.assumptions_accepted == ("cni-enforces-networkpolicy",)


def test_an_assumption_does_not_soften_an_edge_that_holds() -> None:
    results = _all_closed(**{"RC-4": _obj("RC-4", _edge("holds", assumptions=("cni-enforces-networkpolicy",)))})
    assert m.decide(results, accepted=frozenset()).state == "not-contained"


def test_two_sources_that_disagree_about_one_edge_are_contradicted() -> None:
    live = m.Source(kind="live", input_digest="b" * 64, locator="/pods/web")
    results = _all_closed(**{"RC-5": _obj("RC-5", _edge("absent"), _edge("holds", source=live))})
    v = m.decide(results, accepted=frozenset())
    assert v.objective_states["RC-5"] == "not-contained"
    assert v.contradictions and v.as_dict()["contradictions"][0]["states"] == ["absent", "holds"]


def test_a_contradiction_is_never_downgraded_to_a_pass() -> None:
    live = m.Source(kind="live", input_digest="b" * 64, locator="/pods/web")
    results = _all_closed(**{"RC-5": _obj("RC-5", _edge("absent"), _edge("undetermined", source=live))})
    v = m.decide(results, accepted=frozenset())
    assert v.state == "contradicted" and v.exit_code == 5


@pytest.mark.parametrize(
    ("states", "worst"),
    [
        (("contained", "undetermined"), "undetermined"),
        (("undetermined", "contradicted"), "contradicted"),
        (("contradicted", "not-contained"), "not-contained"),
        (("contained", "contained"), "contained"),
    ],
)
def test_the_worst_state_wins(states: tuple[str, str], worst: str) -> None:
    assert m.worst(states) == worst


def test_an_unknown_state_or_relation_is_refused() -> None:
    with pytest.raises(ValueError):
        _edge("maybe")
    with pytest.raises(ValueError):
        m.Edge(src="a", dst="b", relation="teleports", state="absent", source=SRC, basis="x")


def test_the_edge_id_ignores_assumption_order_and_changes_with_the_path() -> None:
    one = _edge(assumptions=("b", "a"))
    two = _edge(assumptions=("a", "b"))
    assert one.id == two.id and len(one.id) == 64
    assert (
        _edge().id
        != m.Edge(
            src="workload:shop/web", dst="node:any", relation="escapes-to-node", state="absent", source=SRC, basis="x"
        ).id
    )


def test_the_verdict_document_is_deterministic_whatever_the_input_order() -> None:
    a = m.decide(_all_closed(**{"RC-3": _obj("RC-3", _edge("holds"))}), accepted=frozenset({"z", "a"}))
    b = m.decide(list(reversed(_all_closed(**{"RC-3": _obj("RC-3", _edge("holds"))}))), accepted=frozenset({"a", "z"}))
    assert json.dumps(a.as_dict(), sort_keys=True) == json.dumps(b.as_dict(), sort_keys=True)


def test_an_optional_objective_decides_but_detection_never_does() -> None:
    cloud = m.decide([*_all_closed(), _obj("RC-8", _edge("undetermined"))], accepted=frozenset())
    assert cloud.state == "undetermined"
    sensor = m.decide([*_all_closed(), _obj("RC-6", _edge("holds"))], accepted=frozenset())
    assert sensor.state == "contained" and sensor.objective_states["RC-6"] == "not-contained"


def test_an_objective_named_twice_is_refused() -> None:
    with pytest.raises(ValueError):
        m.decide([*_all_closed(), _obj("RC-1", _edge("absent"))], accepted=frozenset())


# -- review findings (G468 red team) ---------------------------------------------------------------------------------


def test_an_empty_edge_iterator_is_undetermined_not_contained() -> None:
    v = m.decide(_all_closed(**{"RC-1": m.ObjectiveResult("RC-1", edges=iter([]))}), accepted=frozenset())
    assert v.objective_states["RC-1"] == "undetermined" and v.state == "undetermined"


def test_a_generator_of_edges_is_materialised_and_reported() -> None:
    v = m.decide(_all_closed(**{"RC-3": m.ObjectiveResult("RC-3", edges=iter([_edge("holds")]))}), accepted=frozenset())
    assert v.state == "not-contained" and any(e["state"] == "holds" for e in v.as_dict()["edges"])


def test_a_path_that_holds_in_rc6_is_not_dropped_when_rc2_says_absent() -> None:
    live = m.Source(kind="live", input_digest="b" * 64, locator="/pods/web")
    shared = _all_closed(**{"RC-2": _obj("RC-2", _edge("absent"))})
    v = m.decide([*shared, _obj("RC-6", _edge("holds", source=live))], accepted=frozenset())
    assert v.state == "not-contained" and v.objective_states["RC-2"] == "not-contained" and v.contradictions


def test_the_same_edge_across_two_objectives_that_disagree_is_a_contradiction() -> None:
    shared = _all_closed(**{"RC-1": _obj("RC-1", _edge("undetermined"))})
    v = m.decide([*shared, _obj("RC-7", _edge("absent"))], accepted=frozenset())
    assert v.state == "contradicted" and v.contradictions


def test_an_empty_assumption_is_refused() -> None:
    with pytest.raises(ValueError):
        _edge(assumptions=(" ",))


def test_an_empty_string_in_accepted_is_refused() -> None:
    with pytest.raises(ValueError):
        m.decide(_all_closed(), accepted=frozenset({"a", ""}))


@pytest.mark.parametrize("field", ["src", "dst", "basis"])
def test_an_edge_with_an_empty_field_is_refused(field: str) -> None:
    kw = {"src": "a", "dst": "b", "relation": "can", "state": "absent", "source": SRC, "basis": "x", field: ""}
    with pytest.raises(ValueError):
        m.Edge(**kw)  # type: ignore[arg-type]


@pytest.mark.parametrize("field", ["input_digest", "locator"])
def test_a_source_with_an_empty_field_is_refused(field: str) -> None:
    kw = {"kind": "live", "input_digest": "d", "locator": "/x", field: ""}
    with pytest.raises(ValueError):
        m.Source(**kw)


def test_an_unaccepted_assumption_is_not_reported_as_a_source_disagreement() -> None:
    live = m.Source(kind="live", input_digest="b" * 64, locator="/pods/web")
    results = _all_closed(**{"RC-4": _obj("RC-4", _edge("absent"), _edge("absent", assumptions=("q",), source=live))})
    v = m.decide(results, accepted=frozenset())
    assert v.state == "undetermined" and not v.contradictions
    assert any("assumption not accepted: q" in r for r in v.reasons)


def test_as_dict_is_identical_when_edges_with_one_id_and_source_are_reordered() -> None:
    a, b = _edge("holds"), m.Edge(**{**_kw(), "state": "absent", "basis": "other"})
    one = m.decide(_all_closed(**{"RC-3": _obj("RC-3", a, b)}), accepted=frozenset()).as_dict()
    two = m.decide(_all_closed(**{"RC-3": _obj("RC-3", b, a)}), accepted=frozenset()).as_dict()
    assert json.dumps(one, sort_keys=True) == json.dumps(two, sort_keys=True)


def _kw() -> dict[str, object]:
    return {
        "src": "workload:shop/web",
        "dst": "serviceaccount:shop/ci-deployer",
        "relation": "runs-as",
        "state": "absent",
        "source": SRC,
        "basis": "rbac v1",
    }


def test_each_edge_in_the_verdict_names_its_objective() -> None:
    edges = m.decide(_all_closed(), accepted=frozenset()).as_dict()["edges"]
    assert {e["objective"] for e in edges} == set(m.REQUIRED_OBJECTIVES)


def test_the_verdict_is_immutable_and_as_dict_returns_copies() -> None:
    v = m.decide(_all_closed(**{"RC-3": _obj("RC-3", _edge("holds"))}), accepted=frozenset())
    v.as_dict()["reasons"].append("x")
    assert "x" not in v.reasons
    with pytest.raises(AttributeError):
        v.state = "contained"  # type: ignore[misc]


def test_a_string_where_a_tuple_belongs_is_refused() -> None:
    with pytest.raises(TypeError):
        _edge(assumptions="cni")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        m.ObjectiveResult("RC-1", edges=(_edge(),), unfollowed="abc")  # type: ignore[arg-type]


def test_open_assumptions_exclude_evidence_only_objectives() -> None:
    other = m.Edge(
        src="pod:x", dst="sensor:y", relation="admitted-by", state="absent", source=SRC, basis="x", assumptions=("q",)
    )
    v = m.decide([*_all_closed(), _obj("RC-6", other)], accepted=frozenset())
    assert v.state == "contained" and "q" not in v.assumptions_open


def test_an_unknown_objective_id_is_refused() -> None:
    with pytest.raises(ValueError):
        m.decide([*_all_closed(), _obj("RC-06", _edge())], accepted=frozenset())


def test_unfollowed_plus_a_holding_edge_is_not_contained() -> None:
    v = m.decide(_all_closed(**{"RC-2": _obj("RC-2", _edge("holds"), unfollowed=("x",))}), accepted=frozenset())
    assert v.state == "not-contained"


def test_every_state_maps_to_its_exit_code() -> None:
    assert m.EXIT_CODES == {"contained": 0, "not-contained": 1, "contradicted": 5, "undetermined": 5}
