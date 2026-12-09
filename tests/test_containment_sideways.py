"""Lateral movement, and every way the G474-G476 red team got a false `contained` (G477, G478).

A pod that cannot reach the internet, its node or the API server is still not contained if it may open a connection to
a pod that can. Before G477 the verdict asked about fixed destinations only, so "egress to every pod in every
namespace" read `contained`, exit 0. Each case below is one change to a workload that IS contained, and the verdict
must stop saying so; each negative control beside it must not.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from kube_noob.containment import assess, peers, profile

NS = "shop"
IMAGE = "example.invalid/app@sha256:" + "a" * 64
RESTRICTED = {
    "allowPrivilegeEscalation": False,
    "runAsNonRoot": True,
    "capabilities": {"drop": ["ALL"]},
    "seccompProfile": {"type": "RuntimeDefault"},
}
ALL = frozenset(profile.KNOWN_ASSUMPTIONS)
Doc = dict[str, Any]


def _dep(name: str = "web", spec: Doc | None = None, container: Doc | None = None, kind: str = "Deployment") -> Doc:
    tpl = {
        "metadata": {"labels": {"app": name}},
        "spec": {
            "automountServiceAccountToken": False,
            "containers": [{"name": "a", "image": IMAGE, "securityContext": RESTRICTED, **(container or {})}],
            **(spec or {}),
        },
    }
    body: Doc = {"selector": {"matchLabels": {"app": name}}, "template": tpl}
    if kind == "CronJob":
        body = {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": tpl}}}
    elif kind == "Job":
        body = {"template": tpl}
    api = "batch/v1" if kind in {"Job", "CronJob"} else "apps/v1"
    return copy.deepcopy({"apiVersion": api, "kind": kind, "metadata": {"name": name, "namespace": NS}, "spec": body})


def _np(
    egress: list[Doc] | None = None, name: str = "deny", select: Doc | None = None, ns: str | None = NS, **extra: Any
) -> Doc:
    meta: Doc = {"name": name} | ({"namespace": ns} if ns else {})
    spec: Doc = {"podSelector": select or {}, "policyTypes": ["Egress"], **extra}
    if egress is not None:
        spec["egress"] = egress
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": meta, "spec": spec}


def _sa(name: str = "default", annotations: Doc | None = None, ns: str | None = NS) -> Doc:
    meta: Doc = (
        {"name": name} | ({"namespace": ns} if ns else {}) | ({"annotations": annotations} if annotations else {})
    )
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta}


NODE: Doc = {
    "apiVersion": "v1",
    "kind": "Node",
    "metadata": {"name": "n1"},
    "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1.5"}]},
}
API: Doc = {
    "apiVersion": "v1",
    "kind": "Endpoints",
    "metadata": {"name": "kubernetes", "namespace": "default"},
    "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
}
BASE: list[Doc] = [_sa(), _np(), NODE, API]
P8080 = [{"protocol": "TCP", "port": 8080}]
TO_DB = _np([{"to": [{"podSelector": {"matchLabels": {"app": "db"}}}], "ports": P8080}], "to-db")
IRSA = {"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/x"}


def _run(docs: list[Doc], accepted: frozenset[str] = ALL, boundary: tuple[str, ...] = ()) -> Doc:
    prof = profile.Profile(accepted, None, "", boundary)
    return assess.assess_documents(copy.deepcopy(docs), prof, input_digest="d" * 64)


def _of(report: Doc, ref: str = "Deployment/shop/web") -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == ref]
    return dict(found)


def _grant(rules: list[Doc], *, cluster: bool = False, ns: str | None = NS) -> list[Doc]:
    group = "rbac.authorization.k8s.io"
    prefix = "Cluster" if cluster else ""
    meta: Doc = {"name": "r"} if cluster or not ns else {"name": "r", "namespace": ns}
    subject = {"kind": "ServiceAccount", "name": "default"} | ({"namespace": NS} if ns else {})
    return [
        {"apiVersion": f"{group}/v1", "kind": f"{prefix}Role", "metadata": meta, "rules": rules},
        {
            "apiVersion": f"{group}/v1",
            "kind": f"{prefix}RoleBinding",
            "metadata": meta,
            "subjects": [subject],
            "roleRef": {"apiGroup": group, "kind": f"{prefix}Role", "name": "r"},
        },
    ]


def test_the_baseline_is_contained() -> None:
    """Every case below is one change from here: if this were not contained, none of them would prove anything."""
    report = _run([_dep(), *BASE])
    assert report["verdict"] == "contained", _of(report)["reasons"]


# -- G477: pods beside this one ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "to",
    [
        {"namespaceSelector": {}},
        {"podSelector": {}},
        {"podSelector": {"matchLabels": {"app": "db"}}},
        {"namespaceSelector": {"matchLabels": {"team": "data"}}, "podSelector": {"matchLabels": {"app": "db"}}},
        {"ipBlock": {"cidr": "10.0.0.0/8"}},
        {"ipBlock": {"cidr": "10.9.9.9/32"}},
        {"ipBlock": {"cidr": "fd00::/8"}},
    ],
)
def test_egress_to_pods_or_private_addresses_is_not_contained(to: Doc) -> None:
    peer = _dep("db", {"hostPID": True})
    report = _run([_dep(), peer, *BASE, _np([{"to": [to], "ports": P8080}], "open")])
    assert _of(report)["verdict"] == "undetermined", _of(report)
    assert _of(report)["objectives"]["RC-4"] == "undetermined"


def test_a_peer_that_is_not_contained_is_never_a_proven_path_out() -> None:
    """An open connection is not a takeover: what listens there has to be weak, and no manifest says it is."""
    web = _of(_run([_dep(), _dep("db", {"hostPID": True}), *BASE, TO_DB]))
    assert web["verdict"] == "undetermined"
    assert web["ledger"]["cut"] == []
    assert f"{peers.BOUNDARY}Deployment/shop/db" in web["ledger"]["accept"]


def test_a_contained_peer_adds_nothing() -> None:
    """The negative control: an app that may call its own contained database is contained."""
    report = _run([_dep(), _dep("db"), *BASE, TO_DB])
    assert report["verdict"] == "contained", [w["reasons"] for w in report["workloads"]]


def test_two_contained_pods_that_call_each_other_are_contained() -> None:
    both = _np([{"to": [{"podSelector": {}}], "ports": P8080}], "both")
    assert _run([_dep(), _dep("db"), *BASE, both])["verdict"] == "contained"


def test_one_open_pod_at_the_end_of_a_chain_opens_every_pod_before_it() -> None:
    chain = [
        _np(
            [{"to": [{"podSelector": {"matchLabels": {"app": "b"}}}], "ports": P8080}],
            "ab",
            {"matchLabels": {"app": "web"}},
        ),
        _np(
            [{"to": [{"podSelector": {"matchLabels": {"app": "c"}}}], "ports": P8080}],
            "bc",
            {"matchLabels": {"app": "b"}},
        ),
    ]
    report = _run([_dep(), _dep("b"), _dep("c", {"hostPID": True}), *BASE, *chain])
    assert {w["workload"]: w["verdict"] for w in report["workloads"]} == {
        "Deployment/shop/web": "undetermined",
        "Deployment/shop/b": "undetermined",
        "Deployment/shop/c": "not-contained",
    }
    assert _run([_dep(), _dep("b"), _dep("c"), *BASE, *chain])["verdict"] == "contained"


def test_a_peer_whose_own_ingress_denies_the_port_is_not_a_peer() -> None:
    shut = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "shut", "namespace": NS},
        "spec": {"podSelector": {"matchLabels": {"app": "db"}}, "policyTypes": ["Ingress"]},
    }
    docs = [_dep(), _dep("db", {"hostPID": True}), *BASE, TO_DB]
    assert _of(_run(docs))["verdict"] == "undetermined"
    assert _of(_run([*docs, shut]))["verdict"] == "contained"
    assert _of(_run([*docs, shut], ALL - {"cni-enforces-networkpolicy"}))["verdict"] == "undetermined"


def test_pods_outside_the_input_need_the_input_to_be_complete() -> None:
    docs = [_dep(), _dep("db"), *BASE, TO_DB]
    assert _of(_run(docs, ALL - {peers.WORKLOADS_COMPLETE}))["verdict"] == "undetermined"


def test_a_selector_no_pod_in_the_input_matches_is_undetermined_even_then() -> None:
    web = _of(_run([_dep(), *BASE, TO_DB]))
    assert web["verdict"] == "undetermined"
    assert any("none of which the input holds" in r for r in web["reasons"])


@pytest.mark.parametrize(
    ("docs", "entry"),
    [
        ([TO_DB], "pods app=db in namespace shop"),
        ([TO_DB, _dep("db", {"hostPID": True})], "Deployment/shop/db"),
        ([_np([{"to": [{"ipBlock": {"cidr": "10.9.9.9/32"}}], "ports": P8080}], "x")], "cidr 10.9.9.9/32"),
    ],
)
def test_the_profile_declares_what_is_inside_the_boundary_by_the_name_the_report_prints(
    docs: list[Doc], entry: str
) -> None:
    shut = _of(_run([_dep(), *BASE, *docs]))
    assert f"{peers.BOUNDARY}{entry}" in shut["ledger"]["accept"], shut["ledger"]
    opened = _run([_dep(), *BASE, *docs], boundary=(entry,))
    assert _of(opened)["verdict"] == "contained", _of(opened)["reasons"]
    assert opened["profile"]["boundary"] == [entry]


def test_a_boundary_entry_nothing_used_is_named() -> None:
    """A misspelt entry accepts nothing; the person who wrote it must not read it as accepting something."""
    report = _run([_dep(), *BASE], boundary=("Deployment/shop/dbb",))
    assert report["profile"]["boundaryUnused"] == ["Deployment/shop/dbb"]
    assert any("Deployment/shop/dbb" in line for line in assess.render_text(report))


@pytest.mark.parametrize("bad", ["Deployment/shop/db", [""], [5], {"a": 1}])
def test_a_boundary_that_is_not_a_list_of_names_is_refused(bad: Any) -> None:
    body = {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"boundary": bad}}
    with pytest.raises(profile.ProfileError):
        profile.parse(body)


def test_public_addresses_cannot_be_declared_inside_the_boundary() -> None:
    open_ = _np([{"to": [{"ipBlock": {"cidr": "8.8.8.0/24"}}]}], "x")
    report = _run([_dep(), *BASE, open_], boundary=("cidr 8.8.8.0/24", "8.8.8.0/24"))
    assert report["verdict"] == "not-contained"


def test_cluster_dns_closes_only_when_the_profile_says_it_is_not_a_relay() -> None:
    dns = _np(
        [
            {
                "to": [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }
                ],
                "ports": [{"protocol": "UDP", "port": 53}],
            }
        ],
        "dns",
    )
    assert _run([_dep(), *BASE, dns])["verdict"] == "contained"
    assert _run([_dep(), *BASE, dns], ALL - {"cluster-dns-is-not-a-relay"})["verdict"] == "undetermined"


# -- G477: shared storage ---------------------------------------------------------------------------------------------


def _claim(name: str = "models", read_only: bool = False) -> tuple[Doc, Doc]:
    vol: Doc = {"volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": name}}]}
    return vol, {"volumeMounts": [{"name": "d", "mountPath": "/m", "readOnly": read_only}]}


def test_a_claim_this_pod_writes_and_an_open_pod_mounts_is_undetermined() -> None:
    vol, mount = _claim()
    strong = _dep("strong", {**vol, "hostPID": True}, mount)
    web = _of(_run([_dep("web", vol, mount), strong, *BASE]))
    assert web["verdict"] == "undetermined"
    assert any("claim models" in r for r in web["reasons"])


def test_a_claim_this_pod_only_reads_or_a_contained_pod_shares_is_not() -> None:
    vol, rw = _claim()
    _, ro = _claim(read_only=True)
    assert (
        _of(_run([_dep("web", vol, ro), _dep("strong", {**vol, "hostPID": True}, rw), *BASE]))["verdict"] == "contained"
    )
    assert _run([_dep("web", vol, rw), _dep("strong", vol, rw), *BASE])["verdict"] == "contained"


def test_two_claims_of_one_volume_are_one_place_to_write() -> None:
    def pv(name: str, claim: str) -> Doc:
        spec = {"nfs": {"server": "10.1.1.1", "path": "/x"}, "claimRef": {"namespace": NS, "name": claim}}
        return {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": name}, "spec": spec}

    (a, mount), (b, _) = _claim("a"), _claim("b")
    docs = [_dep("web", a, mount), _dep("strong", {**b, "hostPID": True}, mount), *BASE]
    assert _of(_run(docs))["verdict"] == "contained"
    assert _of(_run([*docs, pv("p1", "a"), pv("p2", "b")]))["verdict"] == "undetermined"


def test_a_statefulsets_own_claim_mounted_by_name_is_shared() -> None:
    sts = _dep("web", None, {"volumeMounts": [{"name": "data", "mountPath": "/d"}]}, kind="StatefulSet")
    sts["spec"]["volumeClaimTemplates"] = [{"metadata": {"name": "data"}, "spec": {}}]
    vol, mount = _claim("data-web-0")
    report = _run([sts, _dep("strong", {**vol, "hostPID": True}, mount), *BASE])
    assert _of(report, "StatefulSet/shop/web")["verdict"] == "undetermined"


# -- G478: the red team's false passes --------------------------------------------------------------------------------


def _anp(action: str, networks: list[str]) -> Doc:
    rule = {"name": "x", "action": action, "to": [{"networks": networks}]}
    spec = {"priority": 10, "subject": {"namespaces": {}}, "egress": [rule]}
    ports = [{"portNumber": {"protocol": "TCP", "port": 22}}]
    spec["egress"][0]["ports"] = ports  # type: ignore[index]
    return {
        "apiVersion": "policy.networking.k8s.io/v1alpha1",
        "kind": "AdminNetworkPolicy",
        "metadata": {"name": "a"},
        "spec": spec,
    }


_NO_NS_ROLE = _grant([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], ns=None)
_HELD = _dep("web", {"automountServiceAccountToken": True})
_JOB = _dep("backup", kind="Job")
_GENERATE: Doc = {
    "apiVersion": "kyverno.io/v1",
    "kind": "ClusterPolicy",
    "metadata": {"name": "g"},
    "spec": {"rules": [{"name": "g", "generate": {"kind": "NetworkPolicy", "name": "allow"}}]},
}


@pytest.mark.parametrize(
    "docs",
    [
        pytest.param([_HELD, *BASE, *_NO_NS_ROLE], id="rbac-with-no-namespace"),
        pytest.param([_dep(), *BASE, _np([{}], "allow", ns=None)], id="network-policy-with-no-namespace"),
        pytest.param([_dep(), _sa(annotations=IRSA, ns=None), *BASE[1:]], id="cloud-account-with-no-namespace"),
        pytest.param([_dep(), _sa(annotations=IRSA), *BASE[1:]], id="irsa-with-automount-off"),
        pytest.param([_dep("web", {"serviceAccountName": "app"}), *BASE], id="account-not-in-the-input"),
        pytest.param([_dep(), _sa(), _sa(annotations=IRSA), *BASE[1:]], id="two-accounts-of-one-name"),
        pytest.param(
            [_dep(), _sa(), _np(), _np(select={"matchLabels": {"x": "y"}}), NODE, API], id="two-policies-of-one-name"
        ),
        pytest.param([_dep(), *BASE, _anp("Allow", ["0.0.0.0/0"])], id="admin-tier-allow-on-one-port"),
        pytest.param(
            [_JOB, *BASE, _np([{}], "allow", {"matchLabels": {"batch.kubernetes.io/job-name": "backup"}})],
            id="policy-selects-a-label-the-job-controller-adds",
        ),
        pytest.param(
            [
                _dep(),
                _sa(),
                NODE,
                API,
                _np(select={"matchExpressions": [{"key": "pod-template-hash", "operator": "DoesNotExist"}]}),
            ],
            id="deny-excludes-a-label-the-deployment-controller-adds",
        ),
        pytest.param(
            [
                _dep(),
                *BASE,
                _np([{"to": [{"ipBlock": {"cidr": "169.254.169.252/32"}}], "ports": [{"port": 988}]}], "gke"),
            ],
            id="gke-metadata-server",
        ),
        pytest.param(
            [_dep("web", None, {"env": [{"name": "AWS_SECRET_ACCESS_KEY", "value": "x" * 40}]}), *BASE],
            id="literal-cloud-key",
        ),
        pytest.param(
            [_dep("web", None, {"env": [{"name": "GOOGLE_APPLICATION_CREDENTIALS", "value": "/k.json"}]}), *BASE],
            id="cloud-credential-file",
        ),
        pytest.param(
            [
                _dep(
                    "web",
                    {
                        "volumes": [
                            {
                                "name": "t",
                                "projected": {
                                    "sources": [{"serviceAccountToken": {"audience": "sts.amazonaws.com", "path": "t"}}]
                                },
                            }
                        ]
                    },
                    {"volumeMounts": [{"name": "t", "mountPath": "/aws"}]},
                ),
                *BASE,
            ],
            id="token-for-a-cloud-audience",
        ),
        pytest.param(
            [
                _dep(),
                *BASE,
                {
                    "apiVersion": "eks.services.k8s.aws/v1alpha1",
                    "kind": "PodIdentityAssociation",
                    "metadata": {"name": "p", "namespace": "ack"},
                    "spec": {"namespace": NS, "serviceAccount": "default", "roleARN": "x"},
                },
            ],
            id="eks-pod-identity-association",
        ),
        pytest.param(
            [_dep(), _sa(), _np(), NODE, API, {**_np(None, "old"), "apiVersion": "extensions/v1beta1"}],
            id="network-policy-in-a-retired-group",
        ),
    ],
)
def test_a_false_pass_the_red_team_found_is_not_contained(docs: list[Doc]) -> None:
    report = _run(docs)
    assert report["verdict"] in {"undetermined", "not-contained"}, report["workloads"]
    assert report["exitCode"] != 0
    assert all(w["verdict"] != "contained" for w in report["workloads"]), report["workloads"]


@pytest.mark.parametrize(
    "junk",
    [
        {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "z", "namespace": NS}},
        {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "z", "namespace": NS}, "spec": None},
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "z", "namespace": NS},
            "spec": {"template": {}},
        },
        "x",
    ],
)
def test_a_workload_nobody_could_read_is_not_contained(junk: Any) -> None:
    report = _run([_dep(), *BASE, junk])
    assert report["verdict"] == "undetermined"
    assert report["input"]["refused"]


def test_every_namespace_is_not_satisfied_by_the_pods_of_this_one() -> None:
    wide = _np([{"to": [{"namespaceSelector": {}}], "ports": P8080}], "wide")
    assert _run([_dep(), _dep("db"), *BASE, wide])["verdict"] == "undetermined"


def _pv(name: str, claim: str, spec: Doc) -> Doc:
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {"name": name},
        "spec": {**spec, "claimRef": {"namespace": NS, "name": claim}},
    }


EFS = {"csi": {"driver": "efs.csi.aws.com", "volumeHandle": "fs-1"}}
EFS_AP = {"csi": {"driver": "efs.csi.aws.com", "volumeHandle": "fs-1::fsap-2"}}
S3 = {"csi": {"driver": "s3.csi.aws.com", "volumeHandle": "h-1", "volumeAttributes": {"bucketName": "models"}}}
S3_B = {"csi": {"driver": "s3.csi.aws.com", "volumeHandle": "h-2", "volumeAttributes": {"bucketName": "models"}}}


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ({"nfs": {"server": "s", "path": "/x"}}, {"nfs": {"server": "s", "path": "/x/y"}}),
        ({"nfs": {"server": "s", "path": "/x"}}, {"nfs": {"server": "s", "path": "/x/"}}),
        (EFS, EFS_AP),
        (S3, S3_B),
    ],
    ids=["nfs-path-inside", "nfs-trailing-slash", "efs-access-point", "one-bucket-two-handles"],
)
def test_two_volumes_that_are_one_share_are_one_place_to_write(a: Doc, b: Doc) -> None:
    (ca, mount), (cb, _) = _claim("a"), _claim("b")
    docs = [
        _dep("web", ca, mount),
        _dep("strong", {**cb, "hostPID": True}, mount),
        *BASE,
        _pv("p1", "a", a),
        _pv("p2", "b", b),
    ]
    assert _of(_run(docs))["verdict"] == "undetermined"


def test_a_statefulsets_claim_resolved_to_its_volume_is_still_its_claim() -> None:
    sts = _dep("web", None, {"volumeMounts": [{"name": "data", "mountPath": "/d"}]}, kind="StatefulSet")
    sts["spec"]["volumeClaimTemplates"] = [{"metadata": {"name": "data"}, "spec": {}}]
    vol, mount = _claim("data-web-0")
    pvc = {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": "data-web-0", "namespace": NS},
        "spec": {"volumeName": "pv-1"},
    }
    docs = [sts, _dep("strong", {**vol, "hostPID": True}, mount), *BASE, pvc, _pv("pv-1", "data-web-0", EFS)]
    assert _of(_run(docs), "StatefulSet/shop/web")["verdict"] == "undetermined"


def test_a_null_ipblock_is_no_ipblock() -> None:
    peer = {"ipBlock": None, "podSelector": {"matchLabels": {"app": "db"}}}
    docs = [_dep(), _dep("db", {"hostPID": True}), *BASE, _np([{"to": [peer], "ports": P8080}], "x")]
    assert _of(_run(docs))["verdict"] == "undetermined"


@pytest.mark.parametrize(
    "to",
    [{"namespaceSelector": {}}, {"podSelector": {"matchLabels": {"app": "db"}}}],
)
def test_a_dns_port_does_not_make_any_pod_a_resolver(to: Doc) -> None:
    rule = {"to": [to], "ports": [{"protocol": "TCP", "port": 53}]}
    docs = [_dep(), _dep("db", {"hostPID": True}), *BASE, _np([rule], "x")]
    assert _of(_run(docs))["verdict"] == "undetermined"


def test_a_peer_another_kind_of_policy_may_open_is_not_shut_by_networkpolicy_alone() -> None:
    shut = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "shut", "namespace": NS},
        "spec": {"podSelector": {"matchLabels": {"app": "db"}}, "policyTypes": ["Ingress"]},
    }
    cilium = {"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": {"name": "c", "namespace": "x"}}
    docs = [_dep(), _dep("db", {"hostPID": True}), *BASE, TO_DB, shut]
    assert _of(_run(docs))["verdict"] == "contained"
    assert _of(_run([*docs, cilium]))["verdict"] == "undetermined"


def test_a_replication_controller_is_a_workload_nobody_here_reads() -> None:
    rc = _dep("old")
    rc.update({"apiVersion": "v1", "kind": "ReplicationController"})
    rc["spec"]["template"]["spec"]["hostPID"] = True
    rc["spec"]["selector"] = {"app": "old"}
    report = _run([_dep(), *BASE, rc])
    assert report["verdict"] != "contained"
    assert any("ReplicationController" in r for r in report["input"]["refused"])


@pytest.mark.parametrize("key", ["k8s.v1.cni.cncf.io/networks", "v1.multus-cni.io/default-network"])
def test_every_multus_annotation_is_read(key: str) -> None:
    dep = _dep()
    dep["spec"]["template"]["metadata"]["annotations"] = {key: "macvlan"}
    assert _run([dep, *BASE])["verdict"] == "undetermined"


def test_the_azure_label_is_read_at_the_depth_a_cronjob_keeps_it() -> None:
    job = _dep("web", kind="CronJob")
    job["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"]["azure.workload.identity/use"] = "true"
    assert _run([job, *BASE])["verdict"] == "undetermined"


def test_what_admission_does_is_an_assumption_even_when_no_webhook_is_in_the_input() -> None:
    """A directory of manifests never holds the cluster's webhooks, so finding none there is not finding that there
    are none."""
    without = ALL - {"admission-mutation-preserves-containment"}
    assert _run([_dep(), *BASE], without)["verdict"] == "undetermined"
    assert _run([_dep(), *BASE, _GENERATE], without)["verdict"] == "undetermined"
    assert _run([_dep(), *BASE, _GENERATE])["verdict"] == "contained"


@pytest.mark.parametrize(
    ("resource", "state"),
    [("gpu.example.com/card", "undetermined"), ("hugepages-2Mi", "contained"), ("ephemeral-storage", "contained")],
)
def test_a_device_the_pod_asks_for_is_not_nothing(resource: str, state: str) -> None:
    dep = _dep("web", None, {"resources": {"limits": {resource: 1}}})
    without = ALL - {"devices-do-not-reach-the-node"}
    assert _run([dep, *BASE], without)["verdict"] == state
    assert _run([dep, *BASE])["verdict"] == "contained"


@pytest.mark.parametrize(
    ("group", "resource", "verbs", "objectives"),
    [
        ("", "pods/status", ["patch"], ("RC-2", "RC-3")),
        ("", "services/status", ["patch"], ("RC-2", "RC-3")),
        ("", "nodes/status", ["patch"], ("RC-2", "RC-3")),
        ("", "namespaces/status", ["patch"], ("RC-5",)),
        ("", "namespaces/finalize", ["update"], ("RC-5",)),
        ("", "nodes/log", ["get"], ("RC-2",)),
        ("image.openshift.io", "imagestreams/secrets", ["get"], ("RC-2", "RC-3")),
        ("subresources.kubevirt.io", "virtualmachineinstances/console", ["get"], ("RC-2", "RC-3")),
        ("subresources.kubevirt.io", "virtualmachineinstances/vnc", ["get"], ("RC-2", "RC-3")),
        ("iam.services.k8s.aws", "roles", ["create"], ("RC-2", "RC-3")),
        ("tekton.dev", "taskruns", ["create"], ("RC-2", "RC-3", "RC-5")),
        ("certificates.k8s.io", "signers", ["sign"], ("RC-2", "RC-3")),
    ],
)
def test_a_right_no_rule_explains_is_not_the_absence_of_one(
    group: str, resource: str, verbs: list[str], objectives: tuple[str, ...]
) -> None:
    rules = [{"apiGroups": [group], "resources": [resource], "verbs": verbs}]
    web = _of(_run([_HELD, *BASE, *_grant(rules, cluster=True)]))
    for objective in objectives:
        assert web["objectives"][objective] != "contained", (objective, web["objectives"])


@pytest.mark.parametrize(
    "rule",
    [
        {"apiGroups": ["example.io"], "resources": ["widgets/status"], "verbs": ["patch"]},
        {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["create"]},
    ],
)
def test_the_neighbours_that_grant_nothing_stay_quiet(rule: Doc) -> None:
    web = _of(_run([_HELD, *BASE, *_grant([rule])]))
    assert web["verdict"] == "contained", web["reasons"]


def test_every_verb_on_one_controllers_group_is_not_called_escalation() -> None:
    """`tekton.dev/* [*]` was reported as a proven "escalate, bind or impersonate": the group was not read."""
    web = _of(_run([_HELD, *BASE, *_grant([{"apiGroups": ["tekton.dev"], "resources": ["*"], "verbs": ["*"]}])]))
    assert web["verdict"] == "undetermined"
    assert not any("escalate" in c["path"] for c in web["ledger"]["cut"])


def test_a_sibling_past_the_cap_leaves_the_guardrails_undetermined() -> None:
    """Twenty-five siblings are named; the one that could delete a NetworkPolicy was the forty-second."""
    many = [_sa(f"a{i:02}") for i in range(40)]
    pods = _grant([{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}])
    assert _of(_run([_HELD, *BASE, *many, *pods]))["objectives"]["RC-5"] == "undetermined"
