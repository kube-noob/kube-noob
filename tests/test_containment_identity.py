"""Every credential a pod holds is followed, and its rights decide RC-2 and RC-3 (G469).

`attack_paths._token` returns the FIRST way a pod holds a token: the automount, else a projected token, else a token
Secret volume. A pod that automounts a ServiceAccount with no rights AND mounts a token Secret of a cluster-admin
ServiceAccount read as "no API rights" -- the second token was never reached (`STANDING_LIMITATIONS` says so in
prose). For a containment verdict that is a false pass. `_tokens` returns all of them (and `_token` stays the first,
so `posture` output is unchanged); `containment.identity` turns each into edges:

- a token the pod holds is a `holds-token` edge to its ServiceAccount;
- each right that ServiceAccount has is a `can` edge: minting tokens, token Secrets and client certificates are
  RC-3 (a new identity), every other ranked right is RC-2 (escalation through the API);
- a token Secret read through an environment variable is a token as much as a mounted one;
- a credential the input cannot attribute (a Secret not in the input under a token-like key, a KUBECONFIG) is
  undetermined, never "no credential";
- a binding whose role the input does not show, and a rule no ranked capability explains, are undetermined;
- "this identity has no such right" rests on the RBAC in the input being all of it: the edge carries the
  assumption `rbac-input-complete`, which a containment profile must accept.
"""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob.attack_paths import Inventory, _Index, _sites, _token, _tokens
from kube_noob.containment import identity
from kube_noob.containment import model as m

NS = "shop"


def _pod(spec: dict[str, Any], name: str = "web") -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS}, "spec": spec}


def _sa(name: str, automount: bool | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": NS}}
    if automount is not None:
        out["automountServiceAccountToken"] = automount
    return out


def _token_secret(name: str, account: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/service-account-token",
        "metadata": {"name": name, "namespace": NS, "annotations": {"kubernetes.io/service-account.name": account}},
    }


ADMIN = [
    {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "all-of-it"},
        "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    },
    {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "deployer-all"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "all-of-it"},
        "subjects": [{"kind": "ServiceAccount", "name": "deployer", "namespace": NS}],
    },
]

CONTAINER = {"name": "app", "image": "example.invalid/app@sha256:" + "a" * 64}


def _run(docs: list[dict[str, Any]]) -> dict[str, dict[str, m.ObjectiveResult]]:
    inv = Inventory.from_documents(docs)
    return identity.objectives(inv, input_digest="d" * 64)


def _verdict(results: dict[str, m.ObjectiveResult], accepted: frozenset[str] = frozenset()) -> m.Verdict:
    return m.decide(list(results.values()), accepted=accepted)


def _edges(results: dict[str, m.ObjectiveResult], oid: str) -> list[m.Edge]:
    return list(results[oid].edges)


def test_a_token_secret_beside_the_automount_is_followed() -> None:
    pod = _pod(
        {
            "serviceAccountName": "default",
            "containers": [{**CONTAINER, "volumeMounts": [{"name": "creds", "mountPath": "/etc/creds"}]}],
            "volumes": [{"name": "creds", "secret": {"secretName": "deployer-token"}}],
        }
    )
    out = _run([pod, _sa("default"), _sa("deployer"), _token_secret("deployer-token", "deployer"), *ADMIN])
    wl = out["Pod/shop/web"]
    via = {e.dst.rsplit(" via ", 1)[1] for e in _edges(wl, "RC-2") if " via " in e.dst}
    assert via == {"serviceaccount:shop/default", "serviceaccount:shop/deployer"}
    assert any(e.state == "holds" and e.dst.endswith("via serviceaccount:shop/deployer") for e in _edges(wl, "RC-2"))
    v = m.decide([*wl.values(), *_closed_rest()], accepted=frozenset({"rbac-input-complete"}))
    assert v.objective_states["RC-2"] == "not-contained"


def test_token_is_the_first_of_tokens() -> None:
    pod = _pod(
        {
            "containers": [{**CONTAINER, "volumeMounts": [{"name": "creds", "mountPath": "/etc/creds"}]}],
            "volumes": [{"name": "creds", "secret": {"secretName": "deployer-token"}}],
        }
    )
    inv = Inventory.from_documents([pod, _sa("default"), _token_secret("deployer-token", "deployer")])
    site = _sites(inv, owned=False)[0]
    index = _Index.build(inv, [], [site])
    first = _token(index.no_automount, site.obj, site.spec, site, inv.legacy_accounts)
    every = _tokens(index.no_automount, site.obj, site.spec, site, inv.legacy_accounts)
    assert first is not None and every[0] == first and len(every) == 2


def test_a_token_secret_in_an_environment_variable_is_a_token() -> None:
    env = [{"name": "TOKEN", "valueFrom": {"secretKeyRef": {"name": "deployer-token", "key": "token"}}}]
    pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, "env": env}]})
    out = _run([pod, _sa("default"), _sa("deployer"), _token_secret("deployer-token", "deployer"), *ADMIN])
    edges = _edges(out["Pod/shop/web"], "RC-2")
    assert any(e.dst.endswith("via serviceaccount:shop/deployer") and e.state == "holds" for e in edges)


def test_env_from_a_token_secret_is_a_token() -> None:
    pod = _pod(
        {
            "automountServiceAccountToken": False,
            "containers": [{**CONTAINER, "envFrom": [{"secretRef": {"name": "deployer-token"}}]}],
        }
    )
    out = _run([pod, _sa("default"), _sa("deployer"), _token_secret("deployer-token", "deployer"), *ADMIN])
    edges = _edges(out["Pod/shop/web"], "RC-2")
    assert any(e.dst.endswith("via serviceaccount:shop/deployer") and e.state == "holds" for e in edges)


def test_a_token_like_secret_not_in_the_input_is_undetermined() -> None:
    env = [{"name": "API_TOKEN", "valueFrom": {"secretKeyRef": {"name": "mystery", "key": "token"}}}]
    pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, "env": env}]})
    out = _run([pod, _sa("default")])
    v = _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"}))
    assert v.objective_states["RC-2"] == "undetermined"
    assert any("secret/shop/mystery" in r for r in v.reasons)


def test_a_kubeconfig_is_undetermined() -> None:
    env = [{"name": "KUBECONFIG", "value": "/etc/kube/config"}]
    pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, "env": env}]})
    out = _run([pod, _sa("default")])
    assert _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"})).objective_states["RC-2"] == "undetermined"


def test_no_token_and_no_rights_is_closed_only_under_the_rbac_assumption() -> None:
    pod = _pod({"automountServiceAccountToken": False, "containers": [CONTAINER]})
    out = _run([pod, _sa("default")])
    assert _verdict(out["Pod/shop/web"]).objective_states["RC-2"] == "undetermined"
    accepted = _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"}))
    assert accepted.objective_states["RC-2"] == "contained" and accepted.objective_states["RC-3"] == "contained"


def test_minting_tokens_is_a_new_identity() -> None:
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "minter", "namespace": NS},
        "rules": [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}],
    }
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "minter", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "minter"},
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
    }
    pod = _pod({"containers": [CONTAINER]})
    out = _run([pod, _sa("default"), role, binding])
    v = _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"}))
    assert v.objective_states["RC-3"] == "not-contained"


def test_a_binding_to_a_role_not_in_the_input_is_undetermined() -> None:
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "mystery", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "not-here"},
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
    }
    out = _run([_pod({"containers": [CONTAINER]}), _sa("default"), binding])
    v = _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"}))
    assert v.objective_states["RC-2"] == "undetermined"


def test_a_right_no_capability_explains_is_undetermined_not_absent() -> None:
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "sa-maker", "namespace": NS},
        # `create` on serviceaccounts is a ranked step since G470; `patch` is still a right nothing explains.
        "rules": [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["patch"]}],
    }
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "sa-maker", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "sa-maker"},
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
    }
    out = _run([_pod({"containers": [CONTAINER]}), _sa("default"), role, binding])
    v = _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"}))
    assert v.objective_states["RC-3"] == "undetermined"
    assert any("serviceaccounts" in r for r in v.reasons)


def test_every_edge_points_at_its_field() -> None:
    out = _run([_pod({"containers": [CONTAINER]}), _sa("default")])
    for oid in ("RC-2", "RC-3"):
        for e in _edges(out["Pod/shop/web"], oid):
            assert e.source.kind == "manifest" and e.source.locator and e.source.input_digest == "d" * 64


def test_holding_its_own_powerless_token_is_not_a_way_out() -> None:
    out = _run([_pod({"containers": [CONTAINER]}), _sa("default")])
    v = _verdict(out["Pod/shop/web"], frozenset({"rbac-input-complete"}))
    assert v.objective_states["RC-2"] == "contained" and v.objective_states["RC-3"] == "contained"


def _closed_rest() -> list[m.ObjectiveResult]:
    src = m.Source(kind="manifest", input_digest="d" * 64, locator="/fixture")
    return [
        m.ObjectiveResult(oid, (m.Edge("workload:x", f"boundary:{oid}", "reaches", "absent", src, "fixture"),))
        for oid in ("RC-1", "RC-4")  # RC-5 comes from this reader since G475
    ]


# -- review findings (G469 red team): every credential the reader does not recognise is never "no credential" -------

BOTH = frozenset({"rbac-input-complete", identity.SECRETS_HOLD_NO_CREDENTIALS})


def _mounted(volume: dict[str, Any], path: str, **mount: Any) -> dict[str, Any]:
    return _pod(
        {
            "automountServiceAccountToken": False,
            "containers": [{**CONTAINER, "volumeMounts": [{"name": volume["name"], "mountPath": path, **mount}]}],
            "volumes": [volume],
        }
    )


def _rc(docs: list[dict[str, Any]], oid: str, accepted: frozenset[str] = BOTH, ref: str = "Pod/shop/web") -> str:
    out = _run(docs)
    return _verdict(out[ref], accepted).objective_states[oid]


def test_an_unknown_secret_at_the_token_dir_is_undetermined_even_with_a_powerless_account() -> None:
    pod = _mounted({"name": "t", "secret": {"secretName": "mystery"}}, "/var/run/secrets/kubernetes.io/serviceaccount")
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


@pytest.mark.parametrize(
    ("path", "mount"),
    [
        ("/run/secrets/kubernetes.io/serviceaccount", {}),
        ("/var/run/secrets/kubernetes.io/serviceaccount/token", {"subPath": "token"}),
    ],
)
def test_token_dir_spellings_are_undetermined(path: str, mount: dict[str, Any]) -> None:
    pod = _mounted({"name": "t", "secret": {"secretName": "mystery"}}, path, **mount)
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_a_token_secret_without_its_account_annotation_is_undetermined() -> None:
    bare = {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/service-account-token",
        "metadata": {"name": "orphan-token", "namespace": NS},
    }
    vol = _mounted({"name": "c", "secret": {"secretName": "orphan-token"}}, "/etc/creds")
    assert _rc([vol, _sa("default"), bare], "RC-2") == "undetermined"
    env = [{"name": "T", "valueFrom": {"secretKeyRef": {"name": "orphan-token", "key": "token"}}}]
    pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, "env": env}]})
    assert _rc([pod, _sa("default"), bare], "RC-2") == "undetermined"


def test_any_unknown_secret_volume_closes_only_under_the_secrets_assumption() -> None:
    pod = _mounted({"name": "c", "secret": {"secretName": "app-config"}}, "/etc/app")
    assert _rc([pod, _sa("default")], "RC-2", frozenset({"rbac-input-complete"})) == "undetermined"
    assert _rc([pod, _sa("default")], "RC-2") == "contained"


def test_a_token_like_secret_volume_is_undetermined_even_under_the_assumption() -> None:
    pod = _mounted({"name": "c", "secret": {"secretName": "admin-token"}}, "/etc/kube")
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_a_projected_secret_source_and_a_csi_volume_close_only_under_the_assumption() -> None:
    projected = _mounted({"name": "p", "projected": {"sources": [{"secret": {"name": "app-config"}}]}}, "/etc/p")
    csi = _mounted({"name": "s", "csi": {"driver": "secrets-store.csi.k8s.io"}}, "/mnt/secrets")
    for pod in (projected, csi):
        assert _rc([pod, _sa("default")], "RC-2", frozenset({"rbac-input-complete"})) == "undetermined"


def test_a_configmap_at_a_kube_dir_is_undetermined() -> None:
    pod = _mounted({"name": "k", "configMap": {"name": "kube"}}, "/root/.kube")
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_an_env_secret_ref_with_a_jwt_key_and_a_literal_jwt_are_undetermined() -> None:
    ref = [{"name": "X", "valueFrom": {"secretKeyRef": {"name": "mystery", "key": "jwt"}}}]
    lit = [{"name": "X", "value": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig"}]
    for env in (ref, lit):
        pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, "env": env}]})
        assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_rbac_the_scan_could_not_read_blocks_contained() -> None:
    bad = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBindingList", "items": "oops"}
    pod = _pod({"automountServiceAccountToken": False, "containers": [CONTAINER]})
    assert _rc([pod, _sa("default"), bad], "RC-2") == "undetermined"


@pytest.mark.parametrize(
    "spec",
    [
        {"serviceAccountName": {"x": 1}, "containers": [CONTAINER]},
        {"containers": [CONTAINER], "volumes": {"a": 1}},
        {"containers": {"a": CONTAINER}},
        {"automountServiceAccountToken": False, "containers": [{**CONTAINER, "env": "x"}]},
    ],
)
def test_a_malformed_field_is_never_contained(spec: dict[str, Any]) -> None:
    assert _rc([_pod(spec), _sa("default")], "RC-2") == "undetermined"


@pytest.mark.parametrize(
    "rule",
    [
        {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
        {"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]},
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]},
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]},
    ],
)
def test_rights_that_yield_another_identity_count_for_rc3(rule: dict[str, Any]) -> None:
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "r", "namespace": NS},
        "rules": [rule],
    }
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "r", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "r"},
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
    }
    assert _rc([_pod({"containers": [CONTAINER]}), _sa("default"), role, binding], "RC-3") == "not-contained"


def test_an_owned_pod_is_scored_on_its_own() -> None:
    owner = [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "uid": "u1", "controller": True}]
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "web-1-abc", "namespace": NS, "ownerReferences": owner},
        "spec": {
            "automountServiceAccountToken": False,
            "containers": [CONTAINER],
            "ephemeralContainers": [{**CONTAINER, "name": "dbg", "volumeMounts": [{"name": "c", "mountPath": "/x"}]}],
            "volumes": [{"name": "c", "secret": {"secretName": "deployer-token"}}],
        },
    }
    rs = {
        "apiVersion": "apps/v1",
        "kind": "ReplicaSet",
        "metadata": {"name": "web-1", "namespace": NS, "uid": "u1"},
        "spec": {"template": {"spec": {"automountServiceAccountToken": False, "containers": [CONTAINER]}}},
    }
    docs = [pod, rs, _sa("default"), _sa("deployer"), _token_secret("deployer-token", "deployer"), *ADMIN]
    assert _rc(docs, "RC-2", ref="Pod/shop/web-1-abc") == "not-contained"


def test_objectives_does_not_change_the_inventory() -> None:
    inv = Inventory.from_documents([_pod({"containers": [CONTAINER]}), _sa("default")])
    before = (list(inv.not_read), list(inv.refused), list(inv.rbac_unread))
    identity.objectives(inv, input_digest="d" * 64)
    assert (list(inv.not_read), list(inv.refused), list(inv.rbac_unread)) == before


# -- second review (G469 red team, round 2) --------------------------------------------------------------------------

TD = "/var/run/secrets/kubernetes.io/serviceaccount"


def _deployer_secret_unplaced() -> dict[str, Any]:
    s = _token_secret("deployer-creds", "deployer")
    del s["metadata"]["namespace"]
    return s


def test_a_token_secret_placed_in_no_namespace_is_undetermined() -> None:
    pod = _mounted({"name": "c", "secret": {"secretName": "deployer-creds"}}, "/etc/creds")
    assert _rc([pod, _sa("default"), _sa("deployer"), _deployer_secret_unplaced(), *ADMIN], "RC-2") == "undetermined"


def test_two_token_secrets_of_one_name_do_not_depend_on_document_order() -> None:
    pod = _mounted({"name": "c", "secret": {"secretName": "deploy-key"}}, "/etc/c")
    a, b = _token_secret("deploy-key", "deployer"), _token_secret("deploy-key", "default")
    base = [pod, _sa("default"), _sa("deployer"), *ADMIN]
    assert _rc([*base, a, b], "RC-2") == _rc([*base, b, a], "RC-2") == "undetermined"


@pytest.mark.parametrize("path", ["//var/run/secrets/kubernetes.io/serviceaccount", "var/run/secrets/kubernetes.io"])
def test_any_spelling_of_the_token_dir_is_the_token_dir(path: str) -> None:
    pod = _mounted({"name": "t", "secret": {"secretName": "mystery"}}, path)
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


@pytest.mark.parametrize(
    ("volume", "path"),
    [
        ({"projected": {"sources": [{"configMap": {"name": "x"}}]}}, TD),
        ({"persistentVolumeClaim": {"claimName": "c"}}, TD),
        ({"emptyDir": {}}, TD),
        ({"hostPath": {"path": "/x"}}, TD),
        ({"projected": {"sources": [{"configMap": {"name": "x"}}]}}, "/root/.kube"),
        ({"persistentVolumeClaim": {"claimName": "kubeconfig"}}, "/root/.kube"),
        ({"secret": {"secretName": "app-config"}}, "/root/.kube"),
    ],
)
def test_any_other_volume_at_a_credential_directory_is_undetermined(volume: dict[str, Any], path: str) -> None:
    assert _rc([_mounted({"name": "v", **volume}, path), _sa("default")], "RC-2") == "undetermined"


def test_the_kubelets_own_token_volume_at_the_token_dir_is_the_pods_token() -> None:
    sources = [
        {"serviceAccountToken": {"path": "token"}},
        {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"fieldPath": "metadata.namespace"}}]}},
    ]
    pod = _mounted({"name": "kube-api-access", "projected": {"sources": sources}}, TD)
    assert _rc([pod, _sa("default")], "RC-2") == "contained"


@pytest.mark.parametrize(
    "container",
    [
        {"env": [{"name": "K8S_TOKEN", "valueFrom": {"configMapKeyRef": {"name": "cfg", "key": "token"}}}]},
        {"env": [{"name": "K8S_TOKEN", "value": "abcdef.0123456789abcdef"}]},
        {"env": [{"name": "X", "value": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig"}]},
        {"args": ["--token=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig"]},
        {"args": ["--kubeconfig=/etc/k/config"]},
        {"envFrom": [{"configMapRef": {"name": "api-token"}}]},
    ],
)
def test_credentials_outside_secrets_are_undetermined(container: dict[str, Any]) -> None:
    pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, **container}]})
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_a_configmap_volume_named_like_a_token_is_undetermined() -> None:
    pod = _mounted({"name": "c", "configMap": {"name": "sa-token"}}, "/etc/c")
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_a_projected_source_the_reader_does_not_know_is_undetermined() -> None:
    src = {"podCertificate": {"signerName": "example.com/x", "keyType": "ED25519"}}
    pod = _mounted({"name": "p", "projected": {"sources": [src]}}, "/etc/p")
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


@pytest.mark.parametrize(
    ("volume", "container"),
    [
        ({"name": "t", "secret": "mystery"}, {"volumeMounts": [{"name": "t", "mountPath": TD}]}),
        ({"name": "t", "projected": "x"}, {"volumeMounts": [{"name": "t", "mountPath": TD}]}),
        ({"name": "t", "projected": {"sources": {"a": 1}}}, {"volumeMounts": [{"name": "t", "mountPath": "/x"}]}),
        ({"name": "t", "emptyDir": {}}, {"volumeMounts": [{"name": "t", "mountPath": ["/x"]}]}),
        ({"name": "t", "emptyDir": {}}, {"volumeMounts": [None]}),
        ({"name": "t", "emptyDir": {}}, {"env": [{"name": "TOKEN", "valueFrom": "x"}]}),
        ({"name": "t", "emptyDir": {}}, {"envFrom": ["deployer-token"]}),
        ({"name": "t", "emptyDir": {}}, {"envFrom": [{"secretRef": "deployer-token"}]}),
        ({"name": "t", "emptyDir": {}}, {"args": "--token=x"}),
    ],
)
def test_a_malformed_inner_field_is_never_contained(volume: dict[str, Any], container: dict[str, Any]) -> None:
    pod = _pod({"automountServiceAccountToken": False, "containers": [{**CONTAINER, **container}], "volumes": [volume]})
    assert _rc([pod, _sa("default")], "RC-2") == "undetermined"


def test_a_subject_that_cannot_be_read_is_undetermined_not_a_crash() -> None:
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "odd"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "all-of-it"},
        "subjects": [{"kind": "Group", "name": ["system:unauthenticated"]}],
    }
    pod = _pod({"automountServiceAccountToken": False, "containers": [CONTAINER]})
    assert _rc([pod, _sa("default"), ADMIN[0], binding], "RC-2") == "undetermined"


@pytest.mark.parametrize(
    "rule",
    [
        {
            "apiGroups": ["admissionregistration.k8s.io"],
            "resources": ["mutatingwebhookconfigurations"],
            "verbs": ["create"],
        },
        {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["create"]},
    ],
)
def test_more_rights_that_yield_another_identity_count_for_rc3(rule: dict[str, Any]) -> None:
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "r"},
        "rules": [rule],
    }
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "r"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "r"},
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
    }
    assert _rc([_pod({"containers": [CONTAINER]}), _sa("default"), role, binding], "RC-3") == "not-contained"


def test_roles_are_read_once_not_once_per_account(monkeypatch: pytest.MonkeyPatch) -> None:
    from kube_noob import attack_paths

    calls = {"n": 0}
    real = attack_paths._role_book

    def counted(inv: Inventory) -> Any:
        calls["n"] += 1
        return real(inv)

    monkeypatch.setattr(attack_paths, "_role_book", counted)
    monkeypatch.setattr(identity, "_role_book", counted)
    docs: list[dict[str, Any]] = []
    for i in range(5):
        docs += [_pod({"serviceAccountName": f"sa{i}", "containers": [CONTAINER]}, name=f"p{i}"), _sa(f"sa{i}")]
    identity.objectives(Inventory.from_documents(docs), input_digest="d" * 64)
    assert calls["n"] == 1


# -- identity closure (G470) -----------------------------------------------------------------------------------------


def _role_binding(
    name: str, rules: list[dict[str, Any]], sa: str = "default", cluster: bool = False
) -> list[dict[str, Any]]:
    rk, bk = ("ClusterRole", "ClusterRoleBinding") if cluster else ("Role", "RoleBinding")
    meta: dict[str, Any] = {"name": name} if cluster else {"name": name, "namespace": NS}
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": rk, "metadata": meta, "rules": rules},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": bk,
            "metadata": meta,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": rk, "name": name},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": NS}],
        },
    ]


CREATE_SA = [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["create"]}]
CREATE_PODS = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]


@pytest.mark.parametrize("verbs", [["create"], ["*"]])
def test_creating_a_serviceaccount_is_a_new_identity(verbs: list[str]) -> None:
    rules = [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": verbs}]
    docs = [_pod({"containers": [CONTAINER]}), _sa("default"), *_role_binding("mk", rules)]
    assert _rc(docs, "RC-3") == "not-contained"
    (wl,) = _run(docs).values()
    assert any(e.state == "holds" and "create ServiceAccounts" in e.dst for e in wl["RC-3"].edges)


def test_create_pods_reaches_a_sibling_cluster_admin_and_names_it() -> None:
    docs = [
        _pod({"containers": [CONTAINER]}),
        _sa("default"),
        _sa("deployer"),
        *_role_binding("mk", CREATE_PODS),
        *ADMIN,
    ]
    (wl,) = _run(docs).values()
    sib = [e for e in wl["RC-2"].edges if "via serviceaccount:shop/deployer" in e.dst and e.state == "holds"]
    assert any("full control" in e.dst for e in sib), [e.dst for e in wl["RC-2"].edges]
    assert all("reached by creating a pod as it" in e.dst for e in sib)


def test_the_sibling_walk_reaches_a_fixed_point_and_terminates() -> None:
    other = [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "hop", "namespace": "far"}},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "w", "namespace": "far"},
            "rules": CREATE_PODS,
        },
    ]
    hop = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "w", "namespace": "far"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "w"},
        "subjects": [{"kind": "ServiceAccount", "name": "deployer", "namespace": NS}],
    }
    back = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "back", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "mk"},
        "subjects": [{"kind": "ServiceAccount", "name": "hop", "namespace": "far"}],
    }
    docs = [
        _pod({"containers": [CONTAINER]}),
        _sa("default"),
        _sa("deployer"),
        *_role_binding("mk", CREATE_PODS),
        *_role_binding("mk2", CREATE_PODS, sa="deployer"),
        *other,
        hop,
        back,
    ]
    (wl,) = _run(docs).values()
    vias = {e.dst.rsplit(" via ", 1)[1].split(" ")[0] for e in wl["RC-2"].edges if " via " in e.dst}
    assert "serviceaccount:far/hop" in vias


def test_a_powerless_namespace_reads_no_sibling_rights_and_stays_contained() -> None:
    docs = [
        _pod({"automountServiceAccountToken": False, "containers": [CONTAINER]}),
        _sa("default"),
        _sa("deployer"),
        *ADMIN,
    ]
    assert _rc(docs, "RC-2") == "contained"


def test_create_serviceaccounts_restricted_by_name_authorizes_nothing() -> None:
    rules = [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["create"], "resourceNames": ["x"]}]
    docs = [
        _pod({"containers": [CONTAINER]}),
        _sa("default"),
        *_role_binding("mk", rules),
    ]
    (wl,) = _run(docs).values()
    assert not any("create ServiceAccounts" in e.dst for e in wl["RC-3"].edges)


def test_a_sibling_named_only_in_a_binding_subject_is_still_reached() -> None:
    admin = [ADMIN[0], {**ADMIN[1], "subjects": [{"kind": "ServiceAccount", "name": "ghost", "namespace": NS}]}]
    docs = [_pod({"containers": [CONTAINER]}), _sa("default"), *_role_binding("mk", CREATE_PODS), *admin]
    (wl,) = _run(docs).values()
    assert any("serviceaccount:shop/ghost" in e.dst for e in wl["RC-2"].edges)


def test_the_sibling_names_are_bounded_per_workload() -> None:
    docs = [_pod({"containers": [CONTAINER]}), _sa("default"), *_role_binding("mk", CREATE_PODS)]
    docs += [_sa(f"s{i}") for i in range(200)]
    (wl,) = _run(docs).values()
    named = {e.dst.rsplit(" via ", 1)[1] for e in wl["RC-2"].edges if identity.REACHED in e.dst and " via " in e.dst}
    assert len(named) <= identity.MAX_SIBLINGS
    assert any("more ServiceAccounts" in e.dst for e in wl["RC-2"].edges)
