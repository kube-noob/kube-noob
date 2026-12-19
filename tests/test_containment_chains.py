"""Steps that look like one intrusion, joined by the pod that took them (G512).

Each runtime reader turns one event into one reason: somebody entered a pod, its token was used from elsewhere, it
wrote a RoleBinding. This file holds the reader that says when several are one pod being used, and the rules it
keeps:

- **Identity joins steps, time never does.** Pod UID when both steps carry it, else pod name and ServiceAccount; two
  pods of one account with different UIDs are two pods, and a step that could belong to either is ``unlinked``.
- **A chain is two or more different steps of one pod**, and it takes RC-2 away (undetermined) from each workload
  owning the pod; a proven one (in order, with a direct observation of compromise) holds it, not contained (G537,
  `tests/test_containment_attack_sequence.py`). The steps keep their own edges.
- **Recon alone changes nothing**: a controller asks what it may do every day. It is listed under ``recon``.
- **Order is reported, never assumed**: a step with no time makes the chain ``ordered: false``, and it is listed.
- **A cloud exchange joins only when the cloud reader attributed it to this cluster** (`--cloud-cluster`).
"""

from __future__ import annotations

import copy
import json
import random
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, chains, cloud, html, profile, runtime, sensors
from tests.containment_as_read import as_read
from tests.test_containment_cloudtrail import ISSUER, _irsa
from tests.test_containment_sensors import _falco
from tests.test_containment_sideways import ALL, NS
from tests.test_containment_token_away import (
    CLOSING,
    HOME,
    OPENING,
    OTHER,
    POD_IP,
    T0,
    UID,
    WORKER_IP,
    _docs,
    _pod,
    _use,
    _worker,
)

Doc = dict[str, Any]
UID2 = "3c5e2b1a-0000-4000-8000-000000000002"
ROLEBINDINGS = {"apiGroup": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": NS, "name": "evil"}


def _at(minute: int, second: int = 0) -> str:
    return f"2026-12-08T10:{minute:02d}:{second:02d}Z"


def _exec(minute: int | None = 10, pod: str = "web", n: int = 0) -> Doc:
    event: Doc = {
        "kind": "Event",
        "auditID": f"exec-{pod}-{n}",
        "stage": "ResponseComplete",
        "verb": "create",
        "user": {"username": "jane"},
        "sourceIPs": ["198.51.100.4"],
        "objectRef": {"resource": "pods", "subresource": "exec", "namespace": NS, "name": pod},
        "responseStatus": {"code": 101},
    }
    if minute is not None:
        event["stageTimestamp"] = event["requestReceivedTimestamp"] = _at(minute)
    return event


def _review(
    minute: int | None = 20, *, pod: str = "web", uid: str = UID, n: int = 0, kind: str = "rules", ip: str = POD_IP
) -> Doc:
    event = _use(
        [ip],
        pod=pod,
        uid=uid,
        at=_at(minute) if minute is not None else T0,
        n=100 + n,
        verb="create",
        objectRef={"apiGroup": "authorization.k8s.io", "resource": f"selfsubject{kind}reviews"},
        responseStatus={"code": 201},
        auditID=f"review-{pod}-{uid}-{n}",
    )
    if minute is None:
        del event["stageTimestamp"], event["requestReceivedTimestamp"]
    return event


def _away(minute: int = 30, *, uid: str = UID) -> Doc:
    return _use([OTHER], uid=uid, at=_at(minute), n=200, auditID=f"away-{uid}")


def _bind(minute: int = 40, *, uid: str = UID, pod: str = "web", ip: str = POD_IP) -> Doc:
    return _use(
        [ip],
        pod=pod,
        uid=uid,
        at=_at(minute),
        n=300,
        verb="create",
        objectRef=ROLEBINDINGS,
        responseStatus={"code": 201},
        auditID=f"bind-{pod}-{uid}",
    )


def _forbid(at: str, n: int, *, code: int | None = 403) -> Doc:
    over: Doc = {
        "auditID": f"forbid-{n}",
        "verb": "list",
        "objectRef": {"resource": "secrets", "namespace": NS},
        "annotations": {"authorization.k8s.io/decision": "forbid", "authorization.k8s.io/reason": ""},
    }
    over["responseStatus"] = {"code": code} if code is not None else {}
    return _use([POD_IP], at=at, n=400 + n, **over)


def _lines(events: list[Doc]) -> list[str]:
    return [json.dumps(e) for e in [OPENING, *events, CLOSING]]


def _run(
    events: list[Doc],
    docs: list[Doc] | None = None,
    *,
    alerts: list[Doc] | None = None,
    trail: list[Doc] | None = None,
    clusters: tuple[str, ...] = (),
    lines: list[str] | None = None,
) -> Doc:
    log = runtime.read(lines if lines is not None else _lines(events), since=T0)
    sensed = sensors.read(json.dumps(a) for a in alerts) if alerts is not None else None
    clouded = cloud.read(json.dumps({"Records": trail})) if trail is not None else None
    return as_read(
        copy.deepcopy(docs if docs is not None else _docs()),
        profile.Profile(ALL),
        input_digest="d" * 64,
        log=log,
        sensors=sensed,
        cloud=clouded,
        clusters=clusters,
    )


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Pod/shop/web"]
    return dict(found)


def _sequence_edges(report: Doc) -> list[str]:
    # A proven sequence holds, so it is a path to cut; any other is evidence to supply (G537).
    return [
        s["path"]
        for w in report["workloads"]
        for s in [*w["ledger"]["cut"], *w["ledger"]["supply"]]
        if "attack sequence" in s["path"]
    ]


FULL = [HOME, _exec(10), _review(20), _away(30), _bind(40)]


def test_the_negative_control_a_controllers_review_and_list_is_no_chain() -> None:
    """A controller asks what it may do and lists what it watches: no other step, no chain, the verdict unchanged."""
    listing = _use([POD_IP], at=_at(21), n=5, verb="list", objectRef={"resource": "configmaps", "namespace": NS})
    report = _run([HOME, _review(20, kind="access"), listing])
    assert report["verdict"] == "contained", _web(report)["reasons"]
    ran = report["runtime"]
    assert ran["chains"] == [] and ran["chainsWithheld"] == 0 and ran["unlinked"] == []
    (recon,) = ran["recon"]
    assert (recon["pod"], recon["account"], recon["uid"]) == (f"{NS}/web", f"{NS}/default", UID)
    assert any("recon only, which changes no verdict" in line for line in assess.render_text(report))


def test_entered_recon_token_away_and_a_rolebinding_on_one_pod_are_one_ordered_chain() -> None:
    report = _run(FULL)
    (chain,) = report["runtime"]["chains"]
    assert chain["pod"] == f"{NS}/web" and chain["account"] == f"{NS}/default" and chain["uid"] == UID
    assert [s["step"] for s in chain["steps"]] == ["entered", "recon", "token away", "escalate"]
    assert chain["sequence"] == ["entered", "recon", "token away", "escalate"]
    assert chain["ordered"] is True and chain["workloads"] == ["Pod/shop/web"]
    assert [s["link"] for s in chain["steps"]] == ["pod name", "pod uid", "pod uid", "pod uid"]
    web = _web(report)
    # G537: in order, with somebody seen inside the pod and its token used away, the chain is proven, and holds RC-2
    # (it read undetermined, exit 5, before; tests/test_containment_attack_sequence.py holds the rule).
    assert chain["proven"] is True and web["objectives"]["RC-2"] == "not-contained"
    assert _sequence_edges(report) == ["running:attack sequence on pod web: entered -> recon -> token away -> escalate"]


def test_a_chain_takes_rc2_away_where_its_steps_alone_do_not() -> None:
    """Somebody entered the pod (RC-1) and its token asked what it may do (nothing alone): together, one intrusion
    that holds the pod's identity. The exec is a direct observation and the two are in order, so since G537 the chain
    is proven and RC-2 is not contained (it read undetermined before); an unordered one stays undetermined
    (`test_a_step_with_no_time_leaves_the_chain_listed_and_not_ordered`)."""
    report = _run([HOME, _exec(10), _review(20)])
    web = _web(report)
    assert web["objectives"]["RC-2"] == "not-contained", web["objectives"]
    assert _sequence_edges(report) == ["running:attack sequence on pod web: entered -> recon"]
    # The control: the entry alone leaves RC-2 where the review put it.
    alone = _web(_run([HOME, _exec(10)]))
    assert alone["objectives"]["RC-2"] == "contained"


def test_steps_of_two_pods_of_one_account_with_different_uids_are_never_joined() -> None:
    """`web` was entered; `worker`, same ServiceAccount, asked what it may do and wrote a RoleBinding later. Close in
    time and one account: still two pods."""
    docs = _docs(_pod(), _worker())
    events = [
        HOME,
        _exec(10),
        _review(11, pod="worker", uid=UID2, ip=WORKER_IP),
        _bind(12, pod="worker", uid=UID2, ip=WORKER_IP),
    ]
    report = _run(events, docs)
    ran = report["runtime"]
    (chain,) = ran["chains"]
    assert chain["pod"] == f"{NS}/worker" and chain["sequence"] == ["recon", "escalate"]
    assert all(c["pod"] != f"{NS}/web" for c in ran["chains"])
    assert not any("pod web" in e for e in _sequence_edges(report))


def test_one_pod_name_with_two_uids_is_two_pods_and_an_entry_into_it_is_unlinked() -> None:
    """A pod recreated under its old name: the review by one UID and the RoleBinding by the other are not joined, and
    the exec, which names only the pod, could be into either."""
    report = _run([HOME, _exec(10), _review(20, uid=UID), _bind(40, uid=UID2)])
    ran = report["runtime"]
    assert ran["chains"] == []
    entered = [u for u in ran["unlinked"] if u["step"] == "entered"]
    assert entered and "2 pods of this name" in entered[0]["why"]
    assert any("not linked to one pod" in line for line in assess.render_text(report))


def test_a_token_step_without_a_uid_joins_by_pod_name_and_account() -> None:
    """A token step that names no UID joins the one pod of its name and account that does."""
    bare = _bind(40)
    del bare["user"]["extra"]["authentication.kubernetes.io/pod-uid"]
    (chain,) = _run([HOME, _review(20), bare])["runtime"]["chains"]
    assert chain["uid"] == UID and [s["link"] for s in chain["steps"]] == ["pod uid", "pod name and account"]


def test_many_steps_of_one_kind_are_not_a_chain() -> None:
    """Two writes by one pod are one kind of step, each on the verdict by itself: no sequence to report."""
    second = _bind(45) | {"auditID": "bind-again", "objectRef": {**ROLEBINDINGS, "name": "evil-2"}}
    report = _run([HOME, _bind(40), second])
    assert report["runtime"]["chains"] == [] and report["runtime"]["recon"] == []
    assert _sequence_edges(report) == []


def test_a_step_with_no_time_leaves_the_chain_listed_and_not_ordered() -> None:
    report = _run([HOME, _exec(None), _review(20)])
    (chain,) = report["runtime"]["chains"]
    assert chain["ordered"] is False
    assert chain["steps"][-1]["step"] == "entered" and chain["steps"][-1]["at"] is None
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    assert any("NOT shown to be in this order" in line for line in assess.render_text(report))


def test_steps_out_of_the_order_an_intrusion_takes_them_are_not_ordered() -> None:
    (chain,) = _run([HOME, _bind(5), _exec(10)])["runtime"]["chains"]
    assert chain["sequence"] == ["escalate", "entered"] and chain["ordered"] is False


def test_a_cloud_exchange_joins_only_when_attributed_to_this_cluster() -> None:
    trail = [_irsa()]
    named = _run([HOME, _review(20)], trail=trail, clusters=("prod", ISSUER))
    (chain,) = named["runtime"]["chains"]
    assert chain["sequence"] == ["recon", "cloud"] and chain["steps"][-1]["link"] == "account"
    # The same trail with no cluster named attributes nothing: recon alone, no chain.
    unnamed = _run([HOME, _review(20)], trail=trail)
    assert unnamed["runtime"]["chains"] == []
    assert len(unnamed["runtime"]["recon"]) == 1


def test_a_cloud_exchange_two_pods_of_its_account_could_have_made_is_unlinked() -> None:
    docs = _docs(_pod(), _worker())
    events = [HOME, _review(20), _review(21, pod="worker", uid=UID2, ip=WORKER_IP)]
    report = _run(events, docs, trail=[_irsa()], clusters=("prod", ISSUER))
    assert report["runtime"]["chains"] == []
    (cloud_step,) = [u for u in report["runtime"]["unlinked"] if u["step"] == "cloud"]
    assert "2 pods or workloads run as this account" in cloud_step["why"]


def test_a_sensor_alert_in_the_pod_is_an_entry() -> None:
    alert = _falco("Critical", pod="web") | {"time": "2026-12-08T10:05:00.000000000Z"}
    (chain,) = _run([HOME, _review(20)], alerts=[alert])["runtime"]["chains"]
    assert chain["sequence"] == ["entered", "recon"] and chain["ordered"] is True


@pytest.mark.parametrize(
    ("times", "burst"),
    [
        ([_at(0), _at(5)], False),  # two refusals are not a burst
        ([_at(0), _at(5), _at(10)], True),  # three within ten minutes, the last at the boundary
        ([_at(0), _at(5), _at(10, 1)], False),  # the third a second outside the window
        ([_at(0), _at(11), _at(22)], False),  # three, never within ten minutes of each other
        ([_at(0), _at(20), _at(21), _at(22)], True),  # three within the window, later
    ],
)
def test_the_forbidden_burst_threshold(times: list[str], burst: bool) -> None:
    report = _run([HOME, *(_forbid(t, n) for n, t in enumerate(times))])
    recon = report["runtime"]["recon"]
    assert bool(recon) is burst, recon
    if burst:
        assert recon[0]["what"].startswith("3 requests refused")
    assert report["runtime"]["chains"] == []


def test_a_forbid_decision_without_a_status_counts_and_a_burst_joins_an_entry() -> None:
    events = [HOME, _exec(1), *(_forbid(_at(m), m, code=None) for m in (2, 3, 4))]
    (chain,) = _run(events)["runtime"]["chains"]
    assert chain["sequence"] == ["entered", "recon"]


def test_chains_are_capped_and_the_rest_counted() -> None:
    events: list[Doc] = [HOME]
    for i in range(chains.MAX_LISTED + 5):
        events += [_exec(10, pod=f"p{i:03d}", n=i), _review(20, pod=f"p{i:03d}", uid=f"uid-{i:03d}", n=i)]
    ran = _run(events)["runtime"]
    assert len(ran["chains"]) == chains.MAX_LISTED and ran["chainsWithheld"] == 5
    assert [c["pod"] for c in ran["chains"]] == sorted(c["pod"] for c in ran["chains"])


def test_every_renderer_shows_the_chain() -> None:
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    report = _run(FULL)
    text = assess.render_text(report)
    (line,) = [x for x in text if "sequence:" in x]
    assert "pod 'shop/web'" in line and "entered -> recon -> token away -> escalate" in line
    assert json.loads(json.dumps(report))["runtime"]["chains"] == report["runtime"]["chains"]
    page = html.render_html(report)
    assert "Steps that look like one intrusion" in page and "entered &rarr; recon &rarr; token away" in page
    tool = Toolkit(Settings()).containment_assess(
        ContainmentIn(manifests=yaml.safe_dump_all(_docs()), audit_log="\n".join(_lines(FULL)), collected_at=T0)
    )
    assert tool["runtime"]["chains"][0]["sequence"] == report["runtime"]["chains"][0]["sequence"]


def test_text_from_input_is_escaped_in_every_renderer() -> None:
    rule = "evil\n<script>alert(1)</script>\x1b[31m"
    alert = _falco("Critical", pod="web", rule=rule) | {"time": "2026-12-08T10:05:00Z"}
    report = _run([HOME, _review(20)], alerts=[alert])
    (chain,) = report["runtime"]["chains"]
    assert rule in chain["steps"][0]["what"]
    text = assess.render_text(report)
    assert all("\x1b" not in line and "\n" not in line for line in text)
    assert "<script>" not in html.render_html(report)


def test_shuffled_input_lines_give_the_same_chains_and_verdicts() -> None:
    later = _use([OTHER], at=_at(45), n=201, auditID="away-again")
    events = [*FULL, later, _forbid(_at(41), 1), _forbid(_at(42), 2), _forbid(_at(43), 3), _review(44, kind="access")]
    lines = _lines(events)
    first = _run([], lines=lines)
    for seed in range(5):
        shuffled = list(lines)
        random.Random(seed).shuffle(shuffled)
        again = _run([], lines=shuffled)
        for key in ("chains", "recon", "unlinked"):
            assert again["runtime"][key] == first["runtime"][key]
        assert [(w["workload"], w["objectives"]) for w in again["workloads"]] == [
            (w["workload"], w["objectives"]) for w in first["workloads"]
        ]


def test_a_token_use_nobody_could_compare_is_not_a_step() -> None:
    """Merged with rt18 M1: a token of an earlier pod of the name cannot be compared, and is undetermined by itself
    (G509). Joined to that pod's own write it read as an intrusion; an unknown is not a step."""
    report = _run([HOME, _bind(40, uid=UID2)])
    assert report["runtime"]["chains"] == []
    assert report["runtime"]["tokenUse"]["uncompared"]


# rt19 (Opus) on G512: each finding, reproduced.


def test_an_entry_and_a_cloud_role_join_a_pod_that_never_called_the_api() -> None:
    """rt19 H1: an exec into `worker`, which made no request, and a role its account took were no chain; with `web`'s
    recon beside them, the role joined `web`. Every Pod the input holds is a candidate."""
    docs = _docs(_worker())
    report = _run([_exec(10, pod="worker")], docs, trail=[_irsa()], clusters=("prod", ISSUER))
    (chain,) = report["runtime"]["chains"]
    assert chain["pod"] == f"{NS}/worker" and chain["sequence"] == ["entered", "cloud"]


def test_a_cloud_role_two_workloads_could_have_taken_is_unlinked_even_if_one_never_called() -> None:
    """rt19 H1: `web` asked what it may do, and a Deployment of the same account never called the API; the role is
    unlinked, not joined to the one pod that happened to make a request."""
    from tests.test_containment_sideways import _dep

    docs = _docs(_pod(), _dep("api"))
    report = _run([HOME, _review(20)], docs, trail=[_irsa()], clusters=("prod", ISSUER))
    assert all("cloud" not in c["sequence"] for c in report["runtime"]["chains"])
    assert [u for u in report["runtime"]["unlinked"] if u["step"] == "cloud"]


def test_making_a_pod_in_a_namespace_nobody_reviewed_is_a_step() -> None:
    """rt19 H2: a reviewed pod's token creating a pod in kube-system escaped every write reader."""
    pwn = _use(
        [POD_IP],
        at=_at(40),
        n=41,
        verb="create",
        objectRef={"resource": "pods", "namespace": "kube-system", "name": "pwn"},
        responseStatus={"code": 201},
    )
    (chain,) = _run([HOME, _exec(10), pwn])["runtime"]["chains"]
    assert chain["sequence"] == ["entered", "escalate"]


def test_a_write_from_before_the_input_was_collected_is_not_a_step() -> None:
    """rt19 M1: `judge` reads writes after collection only; a chain read the start-up write too."""
    early = _bind(40) | {"stageTimestamp": "2026-12-08T09:59:30Z", "requestReceivedTimestamp": "2026-12-08T09:59:30Z"}
    report = _run([HOME, early, _review(20)])
    assert report["runtime"]["chains"] == []
    # Not a step, and not a pass either: the input holds no RoleBinding "evil", so the write is not in it (G548).
    assert report["verdict"] == "undetermined"
    assert [c["how"] for c in report["runtime"]["changed"]] == [
        "before the input was collected at 2026-12-08T10:00:00+00:00, and the input does not hold it"
    ]


def test_a_pods_token_entering_another_pod_is_its_own_step() -> None:
    """rt19 M4: `web`'s token exec'd into `worker`; `web` read as recon only."""
    docs = _docs(_pod(), _worker())
    sideways = _use(
        [POD_IP],
        at=_at(25),
        n=25,
        verb="create",
        objectRef={"resource": "pods", "subresource": "exec", "namespace": NS, "name": "worker"},
        responseStatus={"code": 101},
    )
    chains_ = _run([HOME, _review(20), sideways], docs)["runtime"]["chains"]
    assert any(c["pod"] == f"{NS}/web" and c["sequence"] == ["recon", "escalate"] for c in chains_)


def test_the_page_names_each_chains_workload_and_an_unknown_time() -> None:
    """rt19 L3."""
    report = _run([HOME, _exec(None), _review(20)])
    page = html.render_html(report)
    assert "workload Pod/shop/web" in page and "an unknown time" in page
