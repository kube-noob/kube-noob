"""Confused deputies: custom resources that make a more powerful controller act for whoever writes them (G480).

A ServiceAccount that may create a Tekton `TaskRun` cannot create a pod; Tekton creates it, as whichever ServiceAccount
the author named. One that may write a Flux `Kustomization` applies manifests with Flux's rights. RBAC calls each of
these "create on some custom resource", so an attack graph that stops at RBAC stops here, and the containment report
said only "unclassified".

This table names what the controller does for the author and the setting that closes it. It never closes anything and
never proves anything: a Role does not show that the controller runs, or how it is configured, so each entry leaves the
objective undetermined -- as a custom resource nothing here names does too.

Each behaviour is from the project's own documentation, at the URL beside it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kube_noob.attack_paths import Grant, _strs
from kube_noob.grants import resource_matches

_ACTS = frozenset({"create", "update", "patch", "*"})


@dataclass(frozen=True)
class Deputy:
    group: str
    resources: tuple[str, ...]
    does: str
    closed_by: str
    source: str
    cluster: bool = False
    """The resource is cluster-scoped: a RoleBinding grants nothing on it."""


AS_ANY_SA = "run a pod as any ServiceAccount of the namespace"
AS_CONTROLLER = "apply any manifest with the controller's rights"

DEPUTIES: tuple[Deputy, ...] = (
    Deputy(
        "kustomize.toolkit.fluxcd.io",
        ("kustomizations",),
        AS_CONTROLLER,
        "Flux's --default-service-account",
        "https://github.com/fluxcd/kustomize-controller/blob/main/docs/spec/v1/kustomizations.md",
    ),
    Deputy(
        "helm.toolkit.fluxcd.io",
        ("helmreleases",),
        AS_CONTROLLER,
        "Flux's --default-service-account",
        "https://github.com/fluxcd/helm-controller/blob/main/docs/spec/v2/helmreleases.md",
    ),
    Deputy(
        "argoproj.io",
        ("applications", "applicationsets", "appprojects"),
        AS_CONTROLLER,
        "an AppProject that limits destinations and kinds, and who may write one",
        "https://github.com/argoproj/argo-cd/blob/master/docs/operator-manual/security.md",
    ),
    Deputy(
        "argoproj.io",
        ("workflows", "cronworkflows"),
        AS_ANY_SA,
        "an admission policy on spec.serviceAccountName",
        "https://github.com/argoproj/argo-workflows/blob/main/docs/security.md",
    ),
    Deputy(
        "tekton.dev",
        ("taskruns", "pipelineruns"),
        AS_ANY_SA,
        "an admission policy on the ServiceAccount a run names (Tekton's default account does not limit it)",
        "https://github.com/tektoncd/pipeline/blob/main/docs/taskruns.md",
    ),
    Deputy(
        "external-secrets.io",
        ("externalsecrets", "clusterexternalsecrets", "clustersecretstores"),
        "copy a credential out of the secret store into a Secret",
        "ClusterSecretStore spec.conditions, and who may write these kinds",
        "https://github.com/external-secrets/external-secrets/blob/main/docs/guides/security-best-practices.md",
    ),
    Deputy(
        "operators.coreos.com",
        ("subscriptions", "clusterserviceversions"),
        "install an operator with the rights its bundle asks for",
        "OperatorGroup spec.serviceAccountName",
        "https://github.com/operator-framework/operator-lifecycle-manager/blob/master/doc/design/scoped-operator-install.md",
    ),
    Deputy(
        "olm.operatorframework.io",
        ("clusterextensions",),
        "install an operator with the rights its bundle asks for",
        "who may write ClusterExtensions",
        "https://github.com/operator-framework/operator-controller/blob/main/docs/api-reference/olmv1-api-reference.md",
        cluster=True,
    ),
    Deputy(
        "velero.io",
        ("restores",),
        "restore any backed-up object with Velero's rights",
        "a narrower role for Velero",
        "https://velero.io/docs/main/rbac/",
    ),
    Deputy(
        "machineconfiguration.openshift.io",
        ("machineconfigs",),
        "write files and units onto every node of a pool",
        "who may write MachineConfigs",
        "https://github.com/openshift/machine-config-operator/blob/main/docs/MachineConfig.md",
        cluster=True,
    ),
    Deputy(
        "build.openshift.io",
        ("buildconfigs", "buildconfigs/instantiate"),
        "run a build in a privileged container on a node",
        "the build-strategy roles (system:build-strategy-docker)",
        "https://github.com/openshift/openshift-docs/blob/main/cicd/builds/securing-builds-by-strategy.adoc",
    ),
    Deputy(
        "kubevirt.io",
        ("virtualmachines", "virtualmachineinstances"),
        "start a virtual machine with any ServiceAccount of the namespace as a disk",
        "an admission policy on the volumes a machine names",
        "https://github.com/kubevirt/user-guide/blob/main/docs/storage/disks_and_volumes.md",
    ),
    Deputy(
        "keda.sh",
        ("scaledjobs",),
        AS_ANY_SA,
        "an admission policy on the job template",
        "https://github.com/kedacore/keda-docs",
    ),
    Deputy(
        "serving.knative.dev",
        ("services",),
        AS_ANY_SA,
        "an admission policy on spec.template.spec.serviceAccountName",
        "https://github.com/knative/specs/blob/main/specs/serving/knative-api-specification-1.0.md",
    ),
    Deputy(
        "kyverno.io",
        ("clusterpolicies",),
        "write objects with Kyverno's background controller, Secrets of other namespaces among them",
        "that controller's ClusterRole",
        "https://release-1-18-0.kyverno.io/docs/policy-types/cluster-policy/generate/",
    ),
)


def acting_for(grants: list[Grant]) -> list[tuple[Deputy, str, str]]:
    """(deputy, the resource a rule names, its scope) for each grant that writes a resource in the table."""
    found: dict[tuple[str, str, str], tuple[Deputy, str, str]] = {}
    for g in grants:
        rule: dict[str, Any] = g.rule
        groups, resources, verbs = _strs(rule.get("apiGroups")), _strs(rule.get("resources")), _strs(rule.get("verbs"))
        # A rule on every group is full control or close to it, and reported as that; naming fifteen controllers that
        # may not be installed beside it would bury it.
        if not verbs & _ACTS or "*" in groups:
            continue
        for d in DEPUTIES:
            if d.group not in groups or (d.cluster and not g.cluster):
                continue
            for resource in d.resources:
                if resource_matches(resources, resource):
                    scope = "cluster" if g.cluster else f"namespace {g.namespace}"
                    found.setdefault((d.group, resource, scope), (d, resource, scope))
    return [found[k] for k in sorted(found)]
