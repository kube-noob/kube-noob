"""A cloud's record of a pod's account exchanging its token for a cloud role, as evidence against a verdict (G496).

The manifests answer RC-8 from what they show: an IRSA annotation, an exported PodIdentityAssociation, a credential in
the environment. An EKS Pod Identity association nobody exported, or a role whose trust policy accepts an account with
no annotation, is in none of them -- but AWS writes each exchange to CloudTrail. The rules this file holds:

- **An exchange can only take a verdict away.** A trail with none, refused ones, ones for other clusters, and records
  that are not exchanges change nothing.
- **An exchange is attributed only to a cluster the caller named.** A trail is per AWS account, and two clusters can
  each have `shop/default`: unnamed, nothing is attributed, and the report says it could not read them.
- **The role a record shows lands on every reviewed workload that runs as the account**, as an undetermined RC-8 edge:
  the exchange proves the role was held, not what it may do.
- **What cannot be attributed is not dropped:** a Pod Identity exchange with no session tags, an IRSA exchange with no
  identity provider, an unreadable line.

Field names from the CloudTrail userIdentity element (type `WebIdentityUser`, `userName`, `identityProvider`) and the
EKS Pod Identity session tags (`eks-cluster-name`, `kubernetes-namespace`, `kubernetes-service-account`).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, cloud, profile
from tests.test_containment_sideways import ALL, BASE, IRSA, NS, _dep, _sa

Doc = dict[str, Any]
ISSUER = "oidc.eks.eu-west-1.amazonaws.com/id/0A1B2C3D4E5F60718293A4B5C6D7E8F9"
PROVIDER = f"arn:aws:iam::123456789012:oidc-provider/{ISSUER}"
ROLE = "arn:aws:iam::123456789012:role/payments-s3"


def _irsa(
    subject: str = f"system:serviceaccount:{NS}:default", provider: str | None = PROVIDER, error: str | None = None
) -> Doc:
    who: Doc = {
        "type": "WebIdentityUser",
        "principalId": f"{provider}:sts.amazonaws.com:{subject}",
        "userName": subject,
    }
    if provider is not None:
        who["identityProvider"] = provider
    rec: Doc = {
        "eventVersion": "1.08",
        "userIdentity": who,
        "eventTime": "2026-12-08T11:00:00Z",
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRoleWithWebIdentity",
        "sourceIPAddress": "203.0.113.7",
        "requestParameters": {"roleArn": ROLE, "roleSessionName": "botocore-session-1"},
    }
    if error:
        rec["errorCode"] = error
    return rec


def _pod_identity(tags: dict[str, str] | None = None, cluster: str = "prod") -> Doc:
    given = (
        {
            "eks-cluster-arn": f"arn:aws:eks:eu-west-1:123456789012:cluster/{cluster}",
            "eks-cluster-name": cluster,
            "kubernetes-namespace": NS,
            "kubernetes-service-account": "default",
            "kubernetes-pod-name": "web-5d8f-x7k2q",
            "kubernetes-pod-uid": "0d3c1f9e",
        }
        if tags is None
        else tags
    )
    return {
        "eventVersion": "1.08",
        "userIdentity": {"type": "AWSService", "invokedBy": "pods.eks.amazonaws.com"},
        "eventTime": "2026-12-08T11:00:00Z",
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "sourceIPAddress": "pods.eks.amazonaws.com",
        "requestParameters": {
            "roleArn": ROLE,
            "roleSessionName": "eks-prod-web-5d8f-x7-0d3c1f9e",
            "tags": [{"key": k, "value": v} for k, v in given.items()],
        },
    }


def _trail(*records: Doc) -> str:
    return json.dumps({"Records": list(records)})


def _run(text: str | None, clusters: tuple[str, ...] = ("prod", ISSUER), docs: list[Doc] | None = None) -> Doc:
    read = cloud.read(text) if text is not None else None
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return assess.assess_documents(
        given, profile.Profile(ALL), input_digest="d" * 64, cloud=read, clusters=clusters if read else ()
    )


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Deployment/shop/web"]
    return dict(found)


OTHER_RECORDS = [
    {"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "eventTime": "t"},
    {"eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "eventTime": "t"},
    # A role assumed by a person, and a chained role the pod's own session assumed: neither is the pod's exchange.
    {"eventSource": "sts.amazonaws.com", "eventName": "AssumeRole", "userIdentity": {"type": "IAMUser"}},
    # GitHub Actions' OIDC subject: a web identity, not a pod's account.
    _irsa(subject="repo:octo/app:ref:refs/heads/main"),
]


def test_the_negative_control_a_trail_with_no_exchange_for_this_cluster_changes_nothing() -> None:
    baseline = _run(None)
    assert baseline["verdict"] == "contained", _web(baseline)["reasons"]
    quiet = _trail(
        *OTHER_RECORDS,
        _irsa(error="AccessDenied"),
        _pod_identity(cluster="staging"),
        _irsa(provider="arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/FFFF"),
    )
    report = _run(quiet)
    assert report["verdict"] == "contained", (report["cloud"], _web(report)["reasons"])
    assert report["cloud"]["refused"] == 1 and report["cloud"]["otherClusters"] == 2
    assert report["cloud"]["other"] == len(OTHER_RECORDS)
    assert "RC-8" not in _web(report)["objectives"]


@pytest.mark.parametrize("record", [_irsa(), _pod_identity()], ids=["irsa", "pod-identity"])
def test_an_exchange_by_the_account_a_workload_runs_as_puts_the_role_on_its_rc8(record: Doc) -> None:
    report = _run(_trail(record))
    web = _web(report)
    assert web["objectives"]["RC-8"] == "undetermined" and web["verdict"] == "undetermined"
    assert any(ROLE in s["path"] for s in web["ledger"]["supply"]), web["ledger"]
    (x,) = report["cloud"]["exchanges"]
    assert x["account"] == "shop/default" and x["role"] == ROLE


def test_an_exchange_by_another_account_leaves_this_workload_alone() -> None:
    record = _irsa(subject=f"system:serviceaccount:{NS}:batch")
    report = _run(_trail(record))
    assert report["verdict"] == "contained"
    assert report["cloud"]["unmatched"] == ["shop/batch"]


def test_an_exchange_in_a_namespace_the_review_did_not_read_is_out_of_scope() -> None:
    report = _run(_trail(_irsa(subject="system:serviceaccount:kube-system:aws-node")))
    assert report["verdict"] == "contained" and report["cloud"]["outOfScope"] == 1


def test_without_a_cluster_named_no_exchange_is_attributed_and_the_report_says_so() -> None:
    report = _run(_trail(_irsa(), _pod_identity()), clusters=())
    assert report["verdict"] == "undetermined"
    assert "RC-8" not in _web(report)["objectives"]
    assert any("no cluster was named" in r for r in report["cloud"]["reasons"])


@pytest.mark.parametrize(
    "named",
    [
        "prod",
        "arn:aws:eks:eu-west-1:123456789012:cluster/prod",
        ISSUER,
        f"https://{ISSUER}/",
        PROVIDER,
        "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "0A1B2C3D4E5F60718293A4B5C6D7E8F9",
    ],
)
def test_the_cluster_may_be_named_by_any_spelling_cloudtrail_writes(named: str) -> None:
    record = _pod_identity() if not named.startswith(("0", "oidc", "https", "arn:aws:iam")) else _irsa()
    assert _web(_run(_trail(record), clusters=(named,)))["objectives"].get("RC-8") == "undetermined"


def test_a_pod_identity_exchange_with_no_session_tags_names_no_account_and_is_not_dropped() -> None:
    record = _pod_identity(tags={"eks-cluster-name": "prod"})
    report = _run(_trail(record))
    assert report["verdict"] == "undetermined"
    assert any("name no account" in r for r in report["cloud"]["reasons"])


def test_an_exchange_that_names_no_cluster_is_not_dropped() -> None:
    report = _run(_trail(_irsa(provider=None), _pod_identity(tags={})))
    assert report["verdict"] == "undetermined"
    assert any("name no cluster" in r for r in report["cloud"]["reasons"])


@pytest.mark.parametrize("ns", ["<NA>", "", "Shop", "a" * 64, "shop default"])
def test_an_account_kubernetes_would_not_write_names_no_account(ns: str) -> None:
    record = _pod_identity(
        tags={"eks-cluster-name": "prod", "kubernetes-namespace": ns, "kubernetes-service-account": "default"}
    )
    report = _run(_trail(record))
    assert report["verdict"] == "undetermined" and "RC-8" not in _web(report)["objectives"]


def test_a_session_tag_given_twice_is_unreadable_not_the_first_or_the_last() -> None:
    record = _pod_identity()
    record["requestParameters"]["tags"].append({"key": "kubernetes-namespace", "value": "elsewhere"})
    report = _run(_trail(record))
    assert report["verdict"] == "undetermined" and "RC-8" not in _web(report)["objectives"]


@pytest.mark.parametrize("line", ["not json", "[1, 2]", '{"foo": 1}', '"text"'])
def test_a_value_that_is_not_a_record_is_not_read_as_a_quiet_one(line: str) -> None:
    report = _run(line + "\n" + json.dumps(_irsa(subject="system:serviceaccount:kube-system:x")))
    assert report["verdict"] == "undetermined"
    assert report["cloud"]["unread"] >= 1


@pytest.mark.parametrize(
    "shape",
    [
        lambda r: json.dumps({"Records": [r]}),
        lambda r: json.dumps([r]),
        lambda r: json.dumps(r) + "\n" + json.dumps(r) + "\n",
        lambda r: json.dumps({"detail-type": "AWS API Call via CloudTrail", "source": "aws.sts", "detail": r}),
        lambda r: "\ufeff" + json.dumps({"Records": [r]}, indent=2),
    ],
    ids=["trail-file", "array", "json-lines", "eventbridge", "bom-pretty"],
)
def test_every_shape_cloudtrail_is_delivered_in_is_read(shape: Any) -> None:
    report = _run(shape(_irsa()))
    assert _web(report)["objectives"].get("RC-8") == "undetermined", report["cloud"]
    assert report["cloud"]["unread"] == 0


def test_an_annotated_account_keeps_its_own_reading_and_gains_the_role_it_was_seen_to_hold() -> None:
    docs = [_dep(), _sa(annotations=IRSA), *BASE[1:]]
    report = _run(_trail(_irsa()), docs=docs)
    supply = [s["path"] for s in _web(report)["ledger"]["supply"]]
    assert any("role/x" in p for p in supply) and any(ROLE in p for p in supply), supply


def test_lookup_events_output_is_read_and_a_string_that_is_not_a_record_is_unread() -> None:
    looked_up = {"Events": [{"EventName": "AssumeRoleWithWebIdentity", "CloudTrailEvent": json.dumps(_irsa())}]}
    assert _web(_run(json.dumps(looked_up)))["objectives"].get("RC-8") == "undetermined"
    broken = {"Events": [{"CloudTrailEvent": "{not json"}, {"EventName": "x"}]}
    report = _run(json.dumps(broken))
    assert report["verdict"] == "undetermined" and report["cloud"]["unread"] == 2


def test_many_exchanges_of_one_role_are_one_path() -> None:
    report = _run(_trail(*[_irsa() for _ in range(200)]))
    paths = [s["path"] for s in _web(report)["ledger"]["supply"] if ROLE in s["path"]]
    assert len(paths) == 1
    assert len(report["cloud"]["exchanges"]) == cloud.MAX_LISTED and report["cloud"]["exchangesWithheld"] == 150


def test_the_command_and_the_mcp_tool_read_the_trail(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    manifests = yaml.safe_dump_all([_dep(), *BASE])
    prof = yaml.safe_dump(
        {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
    )
    trail = _trail(_pod_identity())
    for name, text in (("m.yaml", manifests), ("p.yaml", prof), ("trail.json", trail)):
        (tmp_path / name).write_text(text)
    argv = [
        "--format",
        "json",
        "posture",
        "contain",
        "-f",
        str(tmp_path / "m.yaml"),
        "--profile",
        str(tmp_path / "p.yaml"),
    ]
    code = main([*argv, "--cloud-events", str(tmp_path / "trail.json"), "--cloud-cluster", "prod"])
    from_cli = json.loads(capsys.readouterr().out)
    tool = Toolkit(Settings()).containment_assess(
        ContainmentIn(manifests=manifests, profile=prof, cloud_events=trail, cloud_cluster=["prod"])
    )
    assert code == 5 == tool["exitCode"] == from_cli["exitCode"]
    assert from_cli["cloud"] == tool["cloud"]


def test_a_cluster_named_without_the_trail_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main

    (tmp_path / "m.yaml").write_text(yaml.safe_dump_all([_dep(), *BASE]))
    code = main(["posture", "contain", "-f", str(tmp_path / "m.yaml"), "--cloud-cluster", "prod"])
    assert code not in (0, 1, 5)
    assert "--cloud-events" in capsys.readouterr().err


def test_the_text_and_the_page_show_the_role_held() -> None:
    from kube_noob.containment import html

    report = _run(_trail(_irsa()))
    assert any(ROLE in line and "shop/default" in line for line in assess.render_text(report))
    page = html.render_html(report)
    assert "Cloud roles the accounts held" in page and ROLE in page


def test_a_page_whose_cloud_section_is_unreadable_does_not_draw_a_verdict() -> None:
    from kube_noob.containment import html

    report = _run(None)
    report["cloud"] = {"broken": True}
    page = html.render_html(report)
    assert "Unrecognised" in page and "cloud section of this report is unreadable" in page


# -- red team rt10 ----------------------------------------------------------------------------------------------------


def _envelope(r: Doc) -> Doc:
    return {"detail-type": "AWS API Call via CloudTrail", "source": "aws.sts", "detail": r}


@pytest.mark.parametrize(
    "shape",
    [
        lambda r: json.dumps([{"EventName": "x", "CloudTrailEvent": json.dumps(r)}]),
        lambda r: json.dumps([_envelope(r)]),
        lambda r: json.dumps({"Records": [_envelope(r)]}),
        lambda r: json.dumps([{"Records": [r]}]),
        lambda r: json.dumps([{"timestamp": 1, "message": json.dumps(r)}]),
        lambda r: json.dumps({"events": [{"timestamp": 1, "message": json.dumps(r)}]}),
    ],
    ids=[
        "lookup-events-array",
        "envelope-array",
        "envelope-in-records",
        "trail-array",
        "cloudwatch-array",
        "cloudwatch",
    ],
)
def test_a_record_inside_any_wrapper_in_an_array_is_read_not_counted_other(shape: Any) -> None:
    report = _run(shape(_irsa()))
    assert _web(report)["objectives"].get("RC-8") == "undetermined", report["cloud"]


@pytest.mark.parametrize(
    "value",
    [{"Records": [{}]}, [{"eventsource": "sts.amazonaws.com", "eventname": "AssumeRoleWithWebIdentity"}], [1]],
    ids=["empty-record", "athena-lower-case", "number"],
)
def test_a_value_inside_a_wrapper_that_is_not_a_record_is_unread(value: Any) -> None:
    report = _run(json.dumps(value))
    assert report["verdict"] == "undetermined" and report["cloud"]["unread"] >= 1


@pytest.mark.parametrize(
    ("record", "named"),
    [
        (
            _irsa(
                provider="arn:aws:iam::123456789012:oidc-provider/rh-oidc.s3.us-east-1.amazonaws.com/23abcdefghijklmnopqrstuvwxyz0123"
            ),
            "23abcdefghijklmnopqrstuvwxyz0123",
        ),
        (_irsa(), f"staging,{ISSUER}"),
        (
            _irsa(provider=f"arn:aws:iam::123456789012:oidc-provider/{ISSUER}"),
            "https://" + ISSUER.replace(".com/", ".com:443/"),
        ),
        (
            _irsa(provider="arn:aws:iam::123456789012:oidc-provider/My-Bucket-OIDC.s3.amazonaws.com"),
            "my-bucket-oidc.s3.amazonaws.com",
        ),
        (
            _pod_identity(
                tags={
                    "eks-cluster-arn": "arn:aws:eks:eu-west-1:123456789012:cluster/prod",
                    "kubernetes-namespace": NS,
                    "kubernetes-service-account": "default",
                }
            ),
            "prod",
        ),
        (
            _pod_identity(
                tags={"eks-cluster-name": "prod", "kubernetes-namespace": NS, "kubernetes-service-account": "default"}
            ),
            "arn:aws:eks:eu-west-1:123456789012:cluster/prod",
        ),
    ],
    ids=["rosa-id", "comma-list", "port", "host-case", "arn-only-record", "name-only-record"],
)
def test_every_spelling_of_this_cluster_attributes_its_exchange(record: Doc, named: str) -> None:
    report = _run(_trail(record), clusters=(named,))
    assert _web(report)["objectives"].get("RC-8") == "undetermined", report["cloud"]


def test_a_short_name_never_matches_an_issuer_that_merely_ends_in_it() -> None:
    record = _irsa(provider="arn:aws:iam::123456789012:oidc-provider/evil.example.com/id/prod")
    report = _run(_trail(record), clusters=("prod", ISSUER))
    assert report["verdict"] == "contained" and report["cloud"]["otherClusters"] == 1


def test_a_cluster_named_in_the_wrong_case_is_a_near_miss_not_another_cluster() -> None:
    report = _run(_trail(_pod_identity(cluster="Prod")), clusters=("prod",))
    assert report["verdict"] == "undetermined"
    assert any("differs only in case" in r for r in report["cloud"]["reasons"])
    assert "Prod" in report["cloud"]["otherClusterNames"]


@pytest.mark.parametrize(
    "who",
    [
        {
            "principalId": f"{PROVIDER}:sts.amazonaws.com:system:serviceaccount:{NS}:default",
            "identityProvider": PROVIDER,
        },
        {"type": "webidentityuser", "userName": f"system:serviceaccount:{NS}:default", "identityProvider": PROVIDER},
    ],
    ids=["no-username", "type-case"],
)
def test_a_web_identity_record_read_from_what_it_does_carry(who: Doc) -> None:
    record = _irsa() | {
        "userIdentity": who,
        "eventSource": "STS.amazonaws.com",
        "eventName": "assumerolewithwebidentity",
    }
    assert _web(_run(_trail(record)))["objectives"].get("RC-8") == "undetermined"


def test_a_web_identity_record_with_no_subject_at_all_is_an_exchange_that_names_no_account() -> None:
    record = _irsa() | {"userIdentity": {"type": "WebIdentityUser", "identityProvider": PROVIDER}}
    report = _run(_trail(record))
    assert report["verdict"] == "undetermined" and any("name no account" in r for r in report["cloud"]["reasons"])


def test_a_pod_identity_record_that_names_the_agent_anywhere_is_read() -> None:
    record = _pod_identity()
    record["userIdentity"] = {"type": "AWSService", "principalId": "pods.eks.amazonaws.com"}
    assert _web(_run(_trail(record)))["objectives"].get("RC-8") == "undetermined"


def test_the_page_says_where_each_exchange_landed_and_counts_out_of_scope() -> None:
    from kube_noob.containment import html

    report = _run(_trail(_irsa(subject="system:serviceaccount:elsewhere:x")))
    page = html.render_html(report)
    assert "in a namespace this review did not read" in page and "namespaces this review did not read" in page


@pytest.mark.parametrize(
    "broken",
    [{"reasons": "x"}, {"reasons": None}, {"unmatched": "x"}, {"clusters": 5}, {"exchanges": ["x"]}],
)
def test_a_cloud_section_with_a_part_of_the_wrong_shape_draws_no_verdict(broken: Doc) -> None:
    from kube_noob.containment import html

    report = _run(_trail(_irsa(subject="system:serviceaccount:elsewhere:x")))
    report["cloud"] = report["cloud"] | broken
    assert "Unrecognised" in html.render_html(report)


def test_a_gzipped_trail_file_is_read_and_a_cut_one_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import gzip

    from kube_noob.cli import main

    data = gzip.compress(_trail(_irsa()).encode())
    report = assess.assess_documents(
        copy.deepcopy([_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        cloud=cloud.read_bytes(data),
        clusters=(ISSUER,),
    )
    assert _web(report)["objectives"].get("RC-8") == "undetermined"
    (tmp_path / "m.yaml").write_text(yaml.safe_dump_all([_dep(), *BASE]))
    (tmp_path / "cut.json.gz").write_bytes(data[: len(data) // 2])
    code = main(
        [
            "posture",
            "contain",
            "-f",
            str(tmp_path / "m.yaml"),
            "--cloud-events",
            str(tmp_path / "cut.json.gz"),
            "--cloud-cluster",
            "prod",
        ]
    )
    assert code not in (0, 1, 5) and "cut short" in capsys.readouterr().err


@pytest.mark.parametrize("text", ["", "  \n\n"])
def test_an_empty_file_is_not_a_quiet_trail(text: str) -> None:
    report = _run(text)
    assert report["verdict"] == "undetermined" and any("empty" in r for r in report["cloud"]["reasons"])


def test_a_record_with_a_key_given_twice_is_unread_not_its_last_copy() -> None:
    text = json.dumps(_irsa())[:-1] + ', "eventSource": "s3.amazonaws.com"}'
    report = _run(text)
    assert report["verdict"] == "undetermined" and report["cloud"]["unread"] == 1 and report["cloud"]["other"] == 0


# -- G502: a cluster named one way cannot rule out a record that names it the other ------------------------------------


def test_a_cluster_named_by_name_cannot_rule_out_an_irsa_exchange_named_by_its_issuer() -> None:
    report = _run(_trail(_irsa()), clusters=("prod",))
    assert report["verdict"] == "undetermined"
    assert report["cloud"]["otherClusters"] == 0
    assert any("name the cluster both ways" in r for r in report["cloud"]["reasons"])


def test_a_cluster_named_by_issuer_cannot_rule_out_a_pod_identity_exchange_named_by_name() -> None:
    report = _run(_trail(_pod_identity(cluster="staging")), clusters=(ISSUER,))
    assert report["verdict"] == "undetermined" and report["cloud"]["otherClusters"] == 0


def test_the_negative_control_named_both_ways_another_clusters_exchanges_change_nothing() -> None:
    other = _irsa(provider="arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/FFFF")
    report = _run(_trail(other, _pod_identity(cluster="staging")), clusters=("prod", ISSUER))
    assert report["verdict"] == "contained" and report["cloud"]["otherClusters"] == 2
