"""RC-1 (no step up inside the pod) and RC-7 (what an escape to the node reaches), and SCCs judged by what they
allow rather than by name (G470).

RC-1 asks every container -- init and ephemeral included -- to be equivalent to Pod Security `restricted`:

- an escape to the node (privileged, a host namespace, a hostPath, a dangerous capability, an unmasked /proc, a
  Windows HostProcess pod) is a path out, and so is a step up inside the container (privilege escalation allowed,
  root, a capability beyond NET_BIND_SERVICE, the default capabilities kept, seccomp or AppArmor unconfined, a
  custom SELinux type, an unsafe sysctl);
- a field the manifest leaves unset is decided by admission (OpenShift's restricted-v2 SCC sets it; plain Kubernetes
  leaves the runtime default, which allows the step), so it closes only under the assumption
  `admission-sets-restricted-defaults`;
- a field that is not the shape the API requires, and a volume type outside the restricted set, are undetermined.

RC-7 is the consequence: every escape that holds reaches the node's identity and the tokens of every pod on it.
"""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob.attack_paths import Inventory, _privileged_scc_names
from kube_noob.containment import inpod
from kube_noob.containment import model as m

NS = "shop"
DEFAULTS = inpod.ADMISSION_DEFAULTS
IMAGE = "example.invalid/app@sha256:" + "a" * 64

RESTRICTED_SC = {
    "allowPrivilegeEscalation": False,
    "runAsNonRoot": True,
    "capabilities": {"drop": ["ALL"]},
    "seccompProfile": {"type": "RuntimeDefault"},
}


def _c(**sc: Any) -> dict[str, Any]:
    return {"name": "app", "image": IMAGE, "securityContext": {**RESTRICTED_SC, **sc}}


def _pod(spec: dict[str, Any], name: str = "web", annotations: dict[str, str] | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "namespace": NS}
    if annotations:
        meta["annotations"] = annotations
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


def _run(docs: list[dict[str, Any]]) -> dict[str, dict[str, m.ObjectiveResult]]:
    return inpod.objectives(Inventory.from_documents(docs), input_digest="d" * 64)


def _state(docs: list[dict[str, Any]], oid: str = "RC-1", accepted: frozenset[str] = frozenset()) -> str:
    """The state of one objective for the only pod spec, the others closed so they decide nothing."""
    out = _run(docs)
    assert len(out) == 1, sorted(out)
    (results,) = out.values()
    v = m.decide([results[oid], *_closed_rest(oid)], accepted=accepted)
    return v.objective_states[oid]


def _closed_rest(oid: str) -> list[m.ObjectiveResult]:
    src = m.Source("manifest", "d" * 64, "/")
    return [
        m.ObjectiveResult(o, (m.Edge("workload:x", f"boundary:{o}", "can", "absent", src, "fixture"),))
        for o in m.REQUIRED_OBJECTIVES
        if o != oid
    ]


def test_a_fully_restricted_pod_is_contained() -> None:
    assert _state([_pod({"containers": [_c()]})]) == "contained"


@pytest.mark.parametrize(
    "sc",
    [
        {"privileged": True},
        {"allowPrivilegeEscalation": True},
        {"runAsUser": 0, "runAsNonRoot": None},
        {"capabilities": {"drop": ["ALL"], "add": ["SYS_PTRACE"]}},
        {"capabilities": {"drop": ["ALL"], "add": ["CHOWN"]}},
        {"capabilities": {"drop": ["NET_RAW"]}},
        {"seccompProfile": {"type": "Unconfined"}},
        {"procMount": "Unmasked"},
        {"seLinuxOptions": {"type": "spc_t"}},
        {"appArmorProfile": {"type": "Unconfined"}},
    ],
)
def test_each_step_up_inside_the_container_is_not_contained(sc: dict[str, Any]) -> None:
    c = _c(**sc)
    c["securityContext"] = {k: v for k, v in c["securityContext"].items() if v is not None}
    assert _state([_pod({"containers": [c]})]) == "not-contained"


@pytest.mark.parametrize(
    "spec",
    [
        {"hostPID": True},
        {"hostIPC": True},
        {"hostNetwork": True},
        {"volumes": [{"name": "h", "hostPath": {"path": "/var/lib/kubelet"}}]},
        {"securityContext": {"sysctls": [{"name": "kernel.msgmax", "value": "1"}]}},
        {"securityContext": {"seccompProfile": {"type": "Unconfined"}}, "containers": [_c(seccompProfile=None)]},
    ],
)
def test_each_pod_level_path_out_is_not_contained(spec: dict[str, Any]) -> None:
    containers = spec.pop("containers", [_c()])
    for c in containers:
        c["securityContext"] = {k: v for k, v in c["securityContext"].items() if v is not None}
    assert _state([_pod({**spec, "containers": containers})]) == "not-contained"


@pytest.mark.parametrize("kind", ["initContainers", "ephemeralContainers"])
def test_init_and_ephemeral_containers_are_judged_too(kind: str) -> None:
    bad = {**_c(privileged=True), "name": "side"}
    assert _state([_pod({"containers": [_c()], kind: [bad]})]) == "not-contained"


def test_a_safe_sysctl_and_a_net_bind_service_add_stay_contained() -> None:
    spec = {
        "securityContext": {"sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]},
        "containers": [_c(capabilities={"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]})],
    }
    assert _state([_pod(spec)]) == "contained"


def test_the_apparmor_annotation_counts() -> None:
    ann = {"container.apparmor.security.beta.kubernetes.io/app": "unconfined"}
    assert _state([_pod({"containers": [_c()]}, annotations=ann)]) == "not-contained"


def test_an_unset_field_closes_only_under_the_admission_assumption() -> None:
    bare = {"name": "app", "image": IMAGE}
    docs = [_pod({"containers": [bare]})]
    assert _state(docs) == "undetermined"
    assert _state(docs, accepted=frozenset({DEFAULTS})) == "contained"


def test_pod_level_settings_apply_to_every_container() -> None:
    pod_sc = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
    c = {
        "name": "app",
        "image": IMAGE,
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
    }
    assert _state([_pod({"securityContext": pod_sc, "containers": [c]})]) == "contained"


def test_a_container_setting_overrides_the_pod() -> None:
    pod_sc = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
    assert (
        _state([_pod({"securityContext": pod_sc, "containers": [_c(runAsUser=0, runAsNonRoot=False)]})])
        == "not-contained"
    )


@pytest.mark.parametrize(
    "spec",
    [
        {"containers": [{"name": "app", "image": IMAGE, "securityContext": "privileged"}]},
        {"containers": [_c(capabilities={"drop": "ALL"})]},
        {"containers": [_c(capabilities={"drop": ["ALL"], "add": "SYS_ADMIN"})]},
        {"containers": [_c(runAsUser="0")]},
        {"containers": [_c(allowPrivilegeEscalation="false")]},
        {"containers": [_c()], "securityContext": "x"},
        {"containers": [_c()], "hostPID": "true"},
        {"containers": [_c()], "volumes": "x"},
    ],
)
def test_a_malformed_field_is_never_contained(spec: dict[str, Any]) -> None:
    assert _state([_pod(spec)], accepted=frozenset({DEFAULTS})) == "undetermined"


def test_a_volume_type_outside_the_restricted_set_is_undetermined() -> None:
    spec = {"containers": [_c()], "volumes": [{"name": "n", "nfs": {"server": "x", "path": "/"}}]}
    assert _state([_pod(spec)]) == "undetermined"


def test_restricted_volume_types_stay_contained() -> None:
    vols = [
        {"name": "a", "configMap": {"name": "c"}},
        {"name": "b", "emptyDir": {}},
        {"name": "c", "persistentVolumeClaim": {"claimName": "p"}},
        {"name": "d", "projected": {"sources": []}},
    ]
    assert _state([_pod({"containers": [_c()], "volumes": vols})]) == "contained"


def test_an_escape_reaches_the_node_and_its_co_tenants_in_rc7() -> None:
    out = _run([_pod({"hostPID": True, "containers": [_c()]})])
    (results,) = out.values()
    rc7 = results["RC-7"]
    assert any(e.state == "holds" and e.relation == "escapes-to-node" for e in rc7.edges)
    assert any("co-tenant" in e.dst for e in rc7.edges)


def test_no_escape_reads_no_node_path_in_rc7() -> None:
    (results,) = _run([_pod({"containers": [_c()]})]).values()
    assert all(e.state == "absent" for e in results["RC-7"].edges)


def test_a_workload_template_and_its_owned_pod_are_both_judged() -> None:
    dep = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": NS},
        "spec": {"template": {"spec": {"containers": [_c(privileged=True)]}}},
    }
    out = _run([dep])
    assert list(out) == ["Deployment/shop/web"]
    edges = out["Deployment/shop/web"]["RC-1"].edges
    assert any(e.state == "holds" and "spec.template.spec.containers[0]" in e.source.locator for e in edges)


def test_edges_carry_the_field_that_proves_them() -> None:
    (results,) = _run([_pod({"containers": [_c(privileged=True)]})]).values()
    held = [e for e in results["RC-1"].edges if e.state == "holds"]
    assert any(e.source.locator == "spec.containers[0].securityContext.privileged" for e in held)


def test_the_inventory_is_not_changed() -> None:
    inv = Inventory.from_documents([_pod({"containers": [_c(privileged=True)]})])
    before = (list(inv.not_read), list(inv.refused))
    inpod.objectives(inv, input_digest="d" * 64)
    assert (list(inv.not_read), list(inv.refused)) == before


# -- SCCs judged by what they allow (G470) ---------------------------------------------------------------------------


def _scc(name: str, **fields: Any) -> dict[str, Any]:
    return {
        "apiVersion": "security.openshift.io/v1",
        "kind": "SecurityContextConstraints",
        "metadata": {"name": name},
        **fields,
    }


@pytest.mark.parametrize(
    "fields",
    [
        {"allowHostPID": True},
        {"allowHostIPC": True},
        {"allowHostNetwork": True},
        {"allowedCapabilities": ["SYS_PTRACE"]},
        {"allowedCapabilities": ["*"]},
        {"defaultAddCapabilities": ["SYS_ADMIN"]},
        {"volumes": ["hostPath"]},
        {"volumes": ["*"]},
        {"allowedCapabilities": "SYS_ADMIN"},
        {"volumes": "hostPath"},
    ],
)
def test_an_scc_is_privileged_by_what_it_allows_not_by_its_name(fields: dict[str, Any]) -> None:
    inv = Inventory.from_documents([_scc("custom", **fields)])
    assert "custom" in _privileged_scc_names(inv)


def test_a_restricted_like_scc_is_not_privileged() -> None:
    scc = _scc(
        "mine",
        allowHostPID=False,
        allowHostIPC=False,
        allowHostNetwork=False,
        allowPrivilegedContainer=False,
        allowedCapabilities=["NET_BIND_SERVICE"],
        volumes=["configMap", "secret", "emptyDir", "projected", "persistentVolumeClaim", "downwardAPI"],
    )
    assert "mine" not in _privileged_scc_names(Inventory.from_documents([scc]))


# -- the SCC a pod may be admitted under (G470, from the Gemini and Grok review) -------------------------------------
# `admission-sets-restricted-defaults` holds on OpenShift only when every SCC the pod's ServiceAccount may use sets
# them. One that does not (anyuid, the v1 `restricted`, a custom RunAsAny SCC) may admit the pod with the image's
# user and the runtime's defaults, so an unset field there is undetermined, not closed by the assumption.

BARE = {"name": "app", "image": IMAGE}


def _use(*scc_names: str, sa: str = "default") -> list[dict[str, Any]]:
    rule: dict[str, Any] = {
        "apiGroups": ["security.openshift.io"],
        "resources": ["securitycontextconstraints"],
        "verbs": ["use"],
    }
    if scc_names:
        rule["resourceNames"] = list(scc_names)
    return [
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "scc", "namespace": NS},
            "rules": [rule],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "scc", "namespace": NS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "scc"},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": NS}],
        },
    ]


@pytest.mark.parametrize("grant", [("anyuid",), ("restricted",), ()])
def test_an_unset_field_is_undetermined_when_a_looser_scc_may_admit_the_pod(grant: tuple[str, ...]) -> None:
    docs = [_pod({"containers": [BARE]}), *_use(*grant)]
    assert _state(docs, accepted=frozenset({DEFAULTS})) == "undetermined"


def test_restricted_v2_alone_keeps_the_assumption() -> None:
    docs = [_pod({"containers": [BARE]}), *_use("restricted-v2", "nonroot-v2")]
    assert _state(docs, accepted=frozenset({DEFAULTS})) == "contained"


def test_an_scc_that_names_the_serviceaccount_counts_as_a_grant() -> None:
    scc = _scc("loose", runAsUser={"type": "RunAsAny"}, users=[f"system:serviceaccount:{NS}:builder"])
    docs = [_pod({"serviceAccountName": "builder", "containers": [BARE]}), scc]
    assert _state(docs, accepted=frozenset({DEFAULTS})) == "undetermined"


def test_a_custom_scc_that_sets_the_restricted_fields_keeps_the_assumption() -> None:
    scc = _scc(
        "tight",
        runAsUser={"type": "MustRunAsRange"},
        allowPrivilegeEscalation=False,
        requiredDropCapabilities=["ALL"],
        seccompProfiles=["runtime/default"],
        allowedCapabilities=[],
        volumes=["configMap", "secret", "emptyDir", "projected"],
    )
    docs = [_pod({"containers": [BARE]}), scc, *_use("tight")]
    assert _state(docs, accepted=frozenset({DEFAULTS})) == "contained"


def test_a_fully_set_pod_is_contained_whatever_scc_it_may_use() -> None:
    assert _state([_pod({"containers": [_c()]}), *_use("anyuid")]) == "contained"


# -- second review (G470 red team) -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "spec",
    [
        {"containers": [_c()], "volumes": [{"name": "h", "hostPath": {"type": "Directory"}}]},
        {"containers": [_c()], "volumes": [{"name": "h", "hostPath": {"path": 1}}]},
        {"containers": [_c()], "volumes": [{"name": "h", "hostPath": None}]},
        {"containers": [_c(procMount="unmasked")]},
        {"containers": [_c(procMount=1)]},
        {"containers": [_c(windowsOptions={"hostProcess": "true"})]},
        {"containers": [_c()], "securityContext": {"windowsOptions": {"hostProcess": "true"}}},
        {"containers": [_c(seccompProfile={"type": ["x"]})]},
        {"containers": [_c(seccompProfile={"type": {}})]},
        {"containers": [_c(appArmorProfile={"type": "Bogus"})]},
        {"containers": [{**_c(), "ports": [{"containerPort": 80, "hostPort": "80"}]}]},
        {"containers": [_c(runAsNonRoot=False)]},
    ],
)
def test_a_malformed_or_unknown_escape_field_is_never_contained(spec: dict[str, Any]) -> None:
    assert _state([_pod(spec)], accepted=frozenset({DEFAULTS})) == "undetermined"


def test_a_host_port_is_a_path_out() -> None:
    c = {**_c(), "ports": [{"containerPort": 80, "hostPort": 80}]}
    assert _state([_pod({"containers": [c]})]) == "not-contained"


@pytest.mark.parametrize("value", ["foo", 5])
def test_an_apparmor_annotation_outside_the_allowed_values_is_undetermined(value: Any) -> None:
    ann = {"container.apparmor.security.beta.kubernetes.io/app": value}
    assert _state([_pod({"containers": [_c()]}, annotations=ann)]) == "undetermined"


@pytest.mark.parametrize("value", ["runtime/default", "localhost/my-profile"])
def test_an_allowed_apparmor_annotation_stays_contained(value: str) -> None:
    ann = {"container.apparmor.security.beta.kubernetes.io/app": value}
    assert _state([_pod({"containers": [_c()]}, annotations=ann)]) == "contained"


def test_the_ray_autoscaler_kuberay_injects_is_judged() -> None:
    ray = {
        "apiVersion": "ray.io/v1",
        "kind": "RayCluster",
        "metadata": {"name": "r", "namespace": NS},
        "spec": {
            "enableInTreeAutoscaling": True,
            "autoscalerOptions": {"resources": {"limits": {"cpu": "1"}}},
            "headGroupSpec": {"template": {"spec": {"containers": [_c()]}}},
        },
    }
    out = _run([ray])
    head = next(r for ref, r in out.items() if "headGroupSpec" in ref)
    v = m.decide([head["RC-1"], *_closed_rest("RC-1")], accepted=frozenset())
    assert v.objective_states["RC-1"] == "undetermined"
    assert any("autoscalerOptions" in e.source.locator for e in head["RC-1"].edges)


def test_a_non_mapping_embedded_container_is_undetermined() -> None:
    isvc = {
        "apiVersion": "serving.kserve.io/v1beta1",
        "kind": "InferenceService",
        "metadata": {"name": "m", "namespace": NS},
        "spec": {"predictor": {"model": "oops"}},
    }
    out = _run([isvc])
    (results,) = out.values()
    v = m.decide([results["RC-1"], *_closed_rest("RC-1")], accepted=frozenset({DEFAULTS}))
    assert v.objective_states["RC-1"] == "undetermined"


def test_a_restricted_windows_pod_needs_no_linux_assumption() -> None:
    spec = {
        "os": {"name": "windows"},
        "securityContext": {"runAsNonRoot": True},
        "containers": [{"name": "app", "image": IMAGE}],
    }
    assert _state([_pod(spec)]) == "contained"


def test_an_scc_allowing_any_flex_volume_is_privileged() -> None:
    inv = Inventory.from_documents([_scc("flex", volumes=["flexVolume", "configMap"])])
    assert "flex" in _privileged_scc_names(inv)
    tight = _scc("flex-ok", volumes=["flexVolume"], allowedFlexVolumes=[{"driver": "example/lvm"}])
    assert "flex-ok" not in _privileged_scc_names(Inventory.from_documents([tight]))
