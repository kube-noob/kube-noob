"""`rhacs break-glass`: break-glass that needs a ticket and a time, and ends by itself (G742)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import breakglass, cel, rhacs_bypass, rhacs_run
from kube_noob.cli import main
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
KEY, UNTIL = breakglass.KEY, breakglass.UNTIL


def z(hours: float) -> str:
    return (NOW + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def web(image: str = "a:1", *, writes: dict[str, float] | None = None, made: float = 0, **notes: str) -> Obj:
    """A Deployment. ``writes``: who wrote to it, and how many hours from now."""
    fields = [{"manager": m, "operation": "Update", "time": z(at)} for m, at in (writes or {}).items()]
    meta = {"name": "web", "namespace": "shop", "creationTimestamp": z(made), "annotations": {"team": "a", **notes},
            **({"managedFields": fields} if fields else {})}  # fmt: skip
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": {"image": image}}


def glass(ticket: str = "INC-7", until: str | None = None) -> dict[str, str]:
    return {KEY: ticket, UNTIL: until if until is not None else z(4)}


def refused(new: Obj, old: Obj | None = None, *, groups: tuple[str, ...] = ("sre",), user: str = "kim", hours: int = 8,
            may: tuple[str, ...] = ("sre",)) -> list[str]:  # fmt: skip
    """The messages of the validations that fail, as the API server works them out, or none when it is not asked."""
    spec = breakglass.documents(r"^(INC|CHG)-[0-9]+$", hours, may)[0]["spec"]
    names = {"object": new, "oldObject": old,
             "request": {"operation": "UPDATE" if old else "CREATE", "namespace": "shop",
             "userInfo": {"username": user, "groups": list(groups)}}}  # fmt: skip
    if not all(cel.evaluate(c["expression"], names) for c in spec["matchConditions"]):
        return []
    held = {**names, "variables": cel.lazy({v["name"]: v["expression"] for v in spec["variables"]}, names)}
    return [v["message"] for v in spec["validations"] if cel.evaluate(v["expression"], held) is not True]


def test_with_a_ticket_and_a_time_it_is_let_through() -> None:
    assert refused(web(**glass())) == []
    assert refused(web("a:2", writes={"kubectl": 0}, **glass()), web(writes={"kubectl": -9})) == []
    assert refused(web()) == [], "a workload without the annotation is not asked about"


@pytest.mark.parametrize(
    ("notes", "says"),
    [
        (glass("because"), "needs a ticket"),
        (glass(""), "needs a ticket"),
        ({KEY: "INC-7"}, "needs an end"),
        (glass(until="tomorrow"), "needs an end"),
        (glass(until="2027-13-45T99:00:00Z"), "needs an end"),
        (glass(until=z(9)), "8 hours at most"),
        (glass(until=z(-1)), "is over"),
    ],
)
def test_what_is_missing_is_said(notes: dict[str, str], says: str) -> None:
    for got in (refused(web(**notes)), refused(web(writes={"k": 0}, **notes), web(writes={"k": -9}))):
        assert len(got) == 1 and says in got[0], got


def test_who_may_set_it_is_held_to_a_group_and_others_may_work_under_it() -> None:
    (said,) = refused(web(**glass()), groups=("devs",))
    assert "is for sre" in said
    old = web(writes={"kubectl": -1}, **glass())
    assert refused(web("a:2", writes={"kubectl": -1, "ci": 0}, **glass()), old, groups=("ci",)) == []
    # To make it longer is to set it
    longer = web(writes={"kubectl": -1, "ci": 0}, **glass(until=z(5)))
    assert len(refused(longer, old, groups=("ci",))) == 1 and refused(longer, old) == []
    assert refused(web(**glass()), groups=(), may=()) == []


def test_when_it_is_over_only_a_change_without_it_goes_through() -> None:
    over = glass(until=z(-1))
    old = web(made=-9, writes={"kubectl": -5}, **over)
    (said,) = refused(web("a:2", made=-9, writes={"kubectl": 0}, **over), old)
    assert "is over" in said
    assert refused(web("a:2", made=-9, writes={"kubectl": 0}), old) == [], "it was taken away"
    assert refused(web(made=-9, writes={"kubectl": 0}, **glass()), old) == [], "a new time by who may"
    # What changes nothing that runs is let through, such as an apply of the same again
    assert refused(web(made=-9, writes={"kubectl": -5}, **over), old) == []


def test_a_change_of_which_no_time_is_known_is_refused() -> None:
    """Taking a field away leaves no time behind, and the old ones would say that it is not over."""
    old = web("a:1", made=-9, writes={"kubectl": -5}, **glass(until=z(-1)))
    less = web("", made=-9, writes={"kubectl": -5}, **glass(until=z(-1)))
    assert any("only takes fields away" in x for x in refused(less, old))


def test_two_writes_in_one_second_have_one_time() -> None:
    """The API server writes no parts of a second. Whoever sets the annotation wrote a field, so the newest is now."""
    before = web(writes={"ci": -3, "kubectl": 0})
    assert refused(web(writes={"ci": -3, "kubectl": 0}, **glass()), before) == []
    assert "is over" in refused(web(writes={"ci": -3, "kubectl": 0}, **glass(until=z(-1))), before)[0]
    assert "8 hours at most" in refused(web(writes={"ci": -3, "kubectl": 0}, **glass(until=z(9))), before)[0]


def test_the_controllers_and_a_deletion_go_on() -> None:
    over = glass(until=z(-1))
    old = web(writes={"kubectl": -5}, **over)
    new = web("a:2", writes={"kubectl": -5, "kube-controller-manager": 0}, **over)
    assert refused(new, old, user="system:serviceaccount:kube-system:deployment-controller") == []
    going = web("a:2", writes={"kubectl": 0}, **over)
    going["metadata"]["deletionTimestamp"] = z(0)
    assert refused(going, old) == []


def test_a_time_that_is_none_is_no_way_through() -> None:
    with pytest.raises(cel.CelError):  # and failurePolicy is Fail
        refused(web(**glass(until="2027-02-30T09:00:00Z")))


def test_bypasses_says_which_one_is_over() -> None:
    over, lasts = web(**glass(until=z(-1))), web(**glass())
    lasts["metadata"]["name"] = "api"
    for o in (over, lasts):
        o["spec"] = {"template": {"spec": {"containers": [{"name": "c", "image": "a:1"}]}}}
    r = rhacs_bypass.report(rhacs_run.Policies(held=[]), [over, lasts], None, now=NOW)
    assert {b["workload"]: b["over"] for b in r["bypasses"]} == {"Deployment/web": True, "Deployment/api": False}
    assert "which is over" in rhacs_bypass.text(r)


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "glass.yaml"
    assert (
        main(["rhacs", "break-glass", "--ticket", "^INC-[0-9]+$", "--hours", "4", "--group", "sre", "-o", str(out)])
        == 0
    )
    policy, binding = yaml.safe_load_all(out.read_text())
    assert policy["spec"]["failurePolicy"] == "Fail" and binding["spec"]["validationActions"] == ["Deny"]
    resources = {r for rule in policy["spec"]["matchConstraints"]["resourceRules"] for r in rule["resources"]}
    assert {"deployments", "statefulsets", "daemonsets", "pods", "cronjobs", "deploymentconfigs"} <= resources
    for name in [v["name"] for v in policy["spec"]["variables"]]:
        assert name.isidentifier()
    for e in [*policy["spec"]["variables"], *policy["spec"]["validations"], *policy["spec"]["matchConditions"]]:
        assert cel.constant_fault(e["expression"]) == ""
    capsys.readouterr()
    assert main(["rhacs", "break-glass", "--ticket", "(", "--hours", "4"]) == 2
    assert main(["rhacs", "break-glass", "--ticket", "x", "--hours", "0"]) == 2
    with pytest.raises(ConfigError):
        breakglass.documents("", 4, [])
