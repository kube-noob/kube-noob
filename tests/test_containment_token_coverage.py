"""A pod's token used where nobody could tell from where is not a clean reading (G509).

`runtime._token_away` compares where a pod's bound token was used with that pod's own address and its node's, from
Pods the input holds with a status. A pod the input holds no status for was skipped: one compared pod vouched for
every other (`tokenUse.compared: 1` read as complete beside a stolen token of another workload's pod), and a log read
without exported Pods compared nothing and said so only in a note, while every verdict stayed contained (Fable lead
round 4, FP-2). The rules held here:

- **A token whose use cannot be compared leaves its workload undetermined on RC-2**, and the report names the pod,
  how many requests, from where (sorted, capped) and why it could not be compared.
- **A pod no reviewed workload owns is listed and changes no verdict**: its token's use says nothing about a
  workload the review read.
- **Negative control: a workload whose token made no request is untouched.**
"""

from __future__ import annotations

import copy
from typing import Any

from kube_noob.containment import assess, html
from tests.test_containment_sideways import BASE, NS, _dep
from tests.test_containment_token_away import HOME, OTHER, POD_IP, _docs, _pod, _run, _use

Doc = dict[str, Any]


def _api() -> Doc:
    d = copy.deepcopy(_dep("api"))
    d["spec"]["template"]["spec"]["automountServiceAccountToken"] = True
    return d


def _by(report: Doc, ref: str) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == ref]
    return dict(found)


def test_one_compared_pod_does_not_vouch_for_another() -> None:
    docs = [*_docs(), _api()]
    report = _run([HOME, _use([OTHER], pod="api-7c9d8-abcde", n=2)], docs)
    use = report["runtime"]["tokenUse"]
    assert use["compared"] == 1
    assert [u["pod"] for u in use["uncompared"]] == [f"{NS}/api-7c9d8-abcde"]
    assert use["uncompared"][0]["workloads"] == [f"Deployment/{NS}/api"]
    assert _by(report, f"Deployment/{NS}/api")["objectives"]["RC-2"] == "undetermined"
    assert report["verdict"] == "undetermined"


def test_the_negative_control_a_workload_whose_token_made_no_request_is_untouched() -> None:
    docs = [*_docs(), _api()]
    report = _run([HOME], docs)
    assert report["runtime"]["tokenUse"]["uncompared"] == []
    assert report["verdict"] == "contained", [w["reasons"] for w in report["workloads"]]


def test_a_pod_no_reviewed_workload_owns_is_listed_and_changes_nothing() -> None:
    report = _run([HOME, _use([OTHER], pod="stranger-5f6d-x1", n=2)])
    (entry,) = report["runtime"]["tokenUse"]["uncompared"]
    assert entry["pod"] == f"{NS}/stranger-5f6d-x1" and entry["workloads"] == []
    assert report["verdict"] == "contained"


def test_sources_are_sorted_capped_and_counted() -> None:
    docs = [*_docs(), _api()]
    uses = [_use([f"203.0.113.{i}"], pod="api-7c9d8-abcde", n=10 + i) for i in (9, 3, 7, 1, 5)]
    report = _run([HOME, *uses], docs)
    (entry,) = report["runtime"]["tokenUse"]["uncompared"]
    assert entry["requests"] == 5
    assert entry["sources"] == ["203.0.113.1", "203.0.113.3", "203.0.113.5"]
    assert entry["sourcesWithheld"] == 2


def test_a_refused_request_still_presented_the_token() -> None:
    docs = [*_docs(), _api()]
    refused = _use([OTHER], pod="api-7c9d8-abcde", n=3, responseStatus={"code": 403})
    report = _run([HOME, refused], docs)
    assert report["runtime"]["tokenUse"]["uncompared"][0]["requests"] == 1
    assert report["verdict"] == "undetermined"


def test_the_same_node_caveat_is_said_when_requests_were_compared() -> None:
    report = _run([HOME])
    assert "same node" in report["runtime"]["tokenUse"]["sameNode"]
    assert any("same node" in line for line in assess.render_text(report))


def test_every_renderer_names_the_pod_whose_token_use_was_not_compared() -> None:
    report = _run([_use([OTHER], n=2)], _docs(_pod(status=False)))
    text = "\n".join(assess.render_text(report))
    assert "token use not compared: pod 'shop/web'" in text
    page = html.render_html(report)
    assert "Tokens used where nobody could tell from where" in page and "shop/web" in page
    assert POD_IP not in report["runtime"]["tokenUse"]["uncompared"][0]["sources"]


def test_the_tool_says_what_the_command_says() -> None:
    import json

    import yaml

    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit
    from tests.test_containment_runtime import OPENING

    docs = _docs(_pod(status=False))
    log = "\n".join(json.dumps(e) for e in (OPENING, _use([OTHER], n=2)))
    from kube_noob.containment import profile

    prof = yaml.safe_dump(
        {
            "apiVersion": profile.API_VERSION,
            "kind": profile.KIND,
            "spec": {"acceptedAssumptions": sorted(profile.KNOWN_ASSUMPTIONS)},
        }
    )
    tool = Toolkit(Settings()).containment_assess(
        ContainmentIn(
            manifests=yaml.safe_dump_all(docs), profile=prof, audit_log=log, collected_at="2026-12-08T10:00:00Z"
        )
    )
    assert [u["pod"] for u in tool["runtime"]["tokenUse"]["uncompared"]] == [f"{NS}/web"]
    assert _by(tool, f"Pod/{NS}/web")["objectives"]["RC-2"] == "undetermined"
    assert BASE  # the bundle's base objects are in the input
