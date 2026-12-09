"""What an RBAC rule grants, read the way the authorizer reads it (KN-S015, KN-S017; G450).

Its own module, not part of `rules.py`, for the reason `cprules.py` and `evidence.py` are: the generated plugin
copy of a module may not exceed 256 KiB and `rules.py` is under a kibibyte from it. The two `@rule` declarations
stay there, in catalogue order, and so does every read of the context: a rule's body asks `ctx.by_kind` for the
kinds it declared and hands the documents over, because `tests/test_absent_kinds.py` reads those calls out of the
rule and does not follow the context into another module. What the documents mean is decided here, and each
function yields `(path, message, severity)` for the rule to turn into a finding (`None` is the rule's own
severity). Nothing here imports `rules.py`.

Three things the rules said that the API server does not do, each read out of kubernetes v1.35.0:

* **`resourceNames` narrows `list` and `watch` too.** `RequestInfoFactory.NewRequestInfo`
  (`staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go`) gives a list or a watch the name of its
  `metadata.name` field selector, and `ResourceNameMatches` (`pkg/apis/rbac/v1/evaluation_helpers.go`) refuses
  a request whose name is not one the rule lists -- the empty name of an unrestricted list included. A grant of
  `list` on Secrets with `resourceNames` hands over the Secrets it names and no other, which is the same grant as
  a `get` with `resourceNames`. KN-S017 reported it as "the values of every Secret in the namespace".
* **A ClusterRole grants where it is bound.** `DefaultRuleResolver.VisitRulesFor`
  (`pkg/registry/rbac/validation/rule.go`) reads every ClusterRoleBinding, and a RoleBinding only for a request
  in the RoleBinding's own namespace, whatever kind its `roleRef` names. A ClusterRole that only RoleBindings
  bind is a namespaced grant, and KN-S017 reported it as "every Secret in the cluster".
* **A resource is a resource of its API group.** `pods` under `metrics.k8s.io` is a metrics reading, and
  `secrets` under an operator's own group is that operator's kind.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from kube_noob.audit.model import Severity
from kube_noob.yamlio import Document, PathT

#: One finding, for the rule to make: where, what it says, and the severity when it is not the rule's own.
Found = tuple[PathT, str, Severity | None]

ESCALATION_VERBS = frozenset({"escalate", "bind", "impersonate"})

WORKLOAD_RESOURCES = frozenset(
    {
        "pods",
        "deployments",
        "replicasets",
        "statefulsets",
        "daemonsets",
        "jobs",
        "cronjobs",
        "replicationcontrollers",
        "deploymentconfigs",
    }
)

WRITE_VERBS = frozenset({"create", "patch", "update", "*"})

#: The API group(s) that serve each resource KN-S017 names. `extensions` served Deployments, ReplicaSets and
#: DaemonSets until 1.16, and an OpenShift 3 DeploymentConfig was in the core group.
RESOURCE_GROUPS: dict[str, frozenset[str]] = {
    "secrets": frozenset({""}),
    "pods": frozenset({""}),
    "pods/exec": frozenset({""}),
    "pods/attach": frozenset({""}),
    "pods/ephemeralcontainers": frozenset({""}),
    "nodes/proxy": frozenset({""}),
    "persistentvolumes": frozenset({""}),
    "replicationcontrollers": frozenset({""}),
    "deployments": frozenset({"apps", "extensions"}),
    "replicasets": frozenset({"apps", "extensions"}),
    "daemonsets": frozenset({"apps", "extensions"}),
    "statefulsets": frozenset({"apps"}),
    "controllerrevisions": frozenset({"apps"}),
    "jobs": frozenset({"batch"}),
    "cronjobs": frozenset({"batch"}),
    "deploymentconfigs": frozenset({"apps.openshift.io", ""}),
}

_RBAC_GROUP = "rbac.authorization.k8s.io"


def rules_of(d: Document) -> list[tuple[int, dict[str, Any]]]:
    rules = d.data.get("rules") if isinstance(d.data, dict) else None
    return [(i, x) for i, x in enumerate(rules or []) if isinstance(x, dict)]


def _strings(value: object) -> set[str]:
    return {str(x) for x in value} if isinstance(value, list) else set()


def names(rr: dict[str, Any], *resources: str) -> set[str]:
    """Which of ``resources`` the rule names IN an API group that serves them.

    A rule whose `apiGroups` is absent, empty or not a list is one the API server refuses ("resource rules must
    supply at least one api group"), and it is read as naming the resource: an unreadable group is not a reason
    to pass a grant of Secrets.
    """
    listed = _strings(rr.get("resources")) & set(resources)
    groups = rr.get("apiGroups")
    if not isinstance(groups, list) or not groups:
        return listed
    held = _strings(groups)
    return {r for r in listed if "*" in held or held & RESOURCE_GROUPS[r]}


def writes(rr: dict[str, Any], resource: str) -> bool:
    return bool(names(rr, resource)) and bool(_strings(rr.get("verbs")) & WRITE_VERBS)


def named_only(rr: dict[str, Any]) -> bool:
    """Whether `resourceNames` confines the rule to objects it names, for every verb that takes a name.

    An empty list restricts nothing, and neither does one that lists the empty name: that is the name an
    unrestricted list carries, so it matches one. A list this cannot read is not taken for a restriction.
    """
    listed = rr.get("resourceNames")
    return isinstance(listed, list) and bool(listed) and all(isinstance(n, str) and n for n in listed)


def bound_where(d: Document, bindings: Iterable[Document], partial_bundle: bool) -> tuple[str, str]:
    """Where a ClusterRole's rules apply, as far as the input shows: ``(scope, words)``.

    ``scope`` is ``"namespaces"`` only when the whole of it was read -- at least one RoleBinding in the input
    names the ClusterRole, no ClusterRoleBinding does, and nothing else could bind it unseen -- and ``words`` then
    names the namespaces. ``bindings`` are the ClusterRoleBindings and RoleBindings the rule read; one it could
    not read is the rule's to ask about (`cannot_judge_absence`) before it reports the narrower scope. It is
    ``"cluster"`` when a ClusterRoleBinding names it, and otherwise ``"unread"`` with the reason, which is never
    a reason to report less: a role nothing here binds can be bound by anything.
    """
    labels = d.data.get("metadata", {}).get("labels") if isinstance(d.data.get("metadata"), dict) else None
    aggregated = isinstance(labels, dict) and any(
        str(k).partition("/")[0] == _RBAC_GROUP and str(k).partition("/")[2].startswith("aggregate-to-") for k in labels
    )
    namespaces: set[str] = set()
    for b in bindings:
        ref = b.data.get("roleRef") if isinstance(b.data, dict) else None
        if not isinstance(ref, dict):
            # A binding that does not say what it binds may bind this.
            return "unread", "a binding in this input does not name its role"
        if ref.get("name") != d.name or ref.get("kind", "ClusterRole") != "ClusterRole":
            continue
        if b.kind == "ClusterRoleBinding":
            return "cluster", ""
        if b.api_version.rpartition("/")[0] != _RBAC_GROUP:
            # An OpenShift 3 binding, or some other group's kind of that name: not one whose reach is read here.
            return "unread", "a RoleBinding of another API group names it"
        namespaces.add(b.namespace or "<default>")
    if aggregated:
        return (
            "unread",
            "it is aggregated into other roles, and they are bound where they are bound",
        )
    if partial_bundle:
        return "unread", "only part of the cluster's objects was passed"
    if not namespaces:
        return "unread", "nothing in this input binds it"
    shown = ", ".join(sorted(namespaces)[:3]) + (f" and {len(namespaces) - 3} more" if len(namespaces) > 3 else "")
    return "namespaces", ("namespace " if len(namespaces) == 1 else "namespaces ") + shown


def escalation_paths(d: Document, scope: str, where: str) -> Iterator[Found]:
    """KN-S017's findings on one Role or ClusterRole. ``scope`` is ``"role"`` for a Role and otherwise what
    `bound_where` answered."""
    role_rules = rules_of(d)
    # A ClusterRole is rated as one unless the input shows the whole of where it is bound.
    wide = scope in ("cluster", "unread")
    confined = f" Only a RoleBinding binds this ClusterRole in this input, in {where}." if scope == "namespaces" else ""
    writes_sts = any(writes(x, "statefulsets") for _, x in role_rules)
    for i, rr in role_rules:
        if writes(rr, "controllerrevisions"):
            pair = (
                "this role also writes StatefulSets, the pair CVE-2026-2270 needs"
                if writes_sts
                else "with write access to StatefulSets from any role, this is CVE-2026-2270"
            )
            yield (
                ("rules", i, "resources"),
                f"Can write ControllerRevisions: {pair} (kube-controller-manager up to v1.34.11, v1.35.8, v1.36.4 "
                "and v1.37.0; fixed in v1.34.12, v1.35.9, v1.36.5 and v1.37.1), which lets a namespace user "
                "create pods in other namespaces. Only controllers need to write ControllerRevisions.",
                Severity.HIGH if writes_sts else Severity.MEDIUM,
            )
    for i, rr in role_rules:
        verbs = _strings(rr.get("verbs"))
        at = ("rules", i, "resources")
        if verbs & ESCALATION_VERBS:
            yield (
                ("rules", i, "verbs"),
                f"Grants {sorted(verbs & ESCALATION_VERBS)}.",
                None,
            )
        # `resourceNames` confines get, list and watch alike to the Secrets it names (see the module's
        # docstring): the least-privilege pattern the upstream RBAC guidance recommends, and not a path.
        if names(rr, "secrets") and verbs & {"get", "list", "watch", "*"} and not named_only(rr):
            # `list` and `watch` return the Secrets' CONTENTS, so one grant hands over every value in scope;
            # a `get` hands over the ones whose names the holder already knows (G240).
            values = sorted(verbs & {"list", "watch", "*"})
            if values:
                sev = Severity.HIGH if wide else Severity.MEDIUM
                if scope == "role":
                    reach = "this hands over the values of every Secret in the namespace, not only the names."
                elif scope == "cluster":
                    reach = "this hands over the values of every Secret in the cluster, not only the names."
                elif scope == "namespaces":
                    reach = (
                        f"this hands over the values of every Secret in {where}, not only the names. Only a "
                        "RoleBinding binds it in this input; a ClusterRoleBinding would make that every Secret "
                        "in the cluster."
                    )
                else:
                    reach = (
                        "under a ClusterRoleBinding this hands over the values of every Secret in the cluster, "
                        f"not only the names. Where it is bound was not read: {where}."
                    )
                message = f"{d.kind} grants {values} on Secrets, which returns their contents: {reach}"
            else:
                sev = Severity.HIGH if wide else Severity.LOW
                message = f"{d.kind} can read Secrets.{confined}"
            yield at, message, sev
        if names(rr, "pods/exec", "pods/attach") and verbs & {"create", "*"}:
            yield at, "Grants exec/attach into pods.", Severity.MEDIUM
        elif names(rr, "pods/exec", "pods/attach") and "get" in verbs:
            # A WebSocket upgrade is a GET (G484): https://kubernetes.io/docs/reference/command-line-tools-reference/
            # feature-gates/ (AuthorizePodWebsocketUpgradeCreatePermission, beta and on from 1.35).
            yield (
                at,
                "Grants get on pods/exec or pods/attach, which opens a shell over a WebSocket before Kubernetes 1.35 "
                "and wherever AuthorizePodWebsocketUpgradeCreatePermission is turned off.",
                Severity.MEDIUM,
            )
        if names(rr, "nodes/proxy"):
            yield at, "Grants nodes/proxy (kubelet API access).", None
        # Kubernetes RBAC good practices, "Workload creation" and "Persistent volume creation":
        # https://github.com/kubernetes/website/blob/main/content/en/docs/concepts/security/rbac-good-practices.md
        workloads = names(rr, *WORKLOAD_RESOURCES)
        if workloads and verbs & WRITE_VERBS:
            yield (
                at,
                f"Can create or change {', '.join(sorted(workloads))}: their pods can run as any ServiceAccount "
                f"in the namespace and mount its Secrets and volumes.{confined}",
                Severity.HIGH if wide else Severity.MEDIUM,
            )
        if names(rr, "pods/ephemeralcontainers") and verbs & {"patch", "update", "*"}:
            yield (
                at,
                "Can add ephemeral containers to running pods: code runs in the pod, like exec.",
                Severity.MEDIUM,
            )
        if names(rr, "persistentvolumes") and verbs & {"create", "*"}:
            yield at, "Can create PersistentVolumes, including hostPath.", None


def operator_groups_only(groups: object) -> list[str]:
    """The API groups a rule names, when every one of them is an operator's own; otherwise nothing.

    "An operator's own" is decided by what the name cannot be: the core group, the wildcard, a group with no dot
    (`apps`, `batch`, `policy`), and anything under `k8s.io`, `kubernetes.io` or `openshift.io`, where the
    platform's own APIs live. That keeps a few CustomResourceDefinition groups on the built-in side
    (`gateway.networking.k8s.io`), which is the side that is rated higher. A list this cannot read names nothing.
    """
    if not isinstance(groups, list):
        return []
    for group in groups:
        if not isinstance(group, str) or "." not in group:
            return []
        if group.split(".")[-2:] in (
            ["k8s", "io"],
            ["kubernetes", "io"],
            ["openshift", "io"],
        ):
            return []
    return sorted(set(groups))


def wildcard_grants(d: Document) -> Iterator[Found]:
    """KN-S015's findings on one Role or ClusterRole.

    The rule is high because a wildcard reaches Secrets and the escalation verbs. `resources: ['*']` in an
    operator's own API group reaches neither: it is every kind of that operator, and it is reported as that.
    """
    for i, rr in rules_of(d):
        wild = [k for k in ("verbs", "resources", "apiGroups") if "*" in (rr.get(k) or [])]
        own = operator_groups_only(rr.get("apiGroups")) if wild == ["resources"] else []
        if own:
            yield (
                ("rules", i),
                f"Rule uses '*' in resources, within {', '.join(own)}: every current and future resource of "
                f"{'that API group' if len(own) == 1 else 'those API groups'}, and none of the cluster's own.",
                Severity.MEDIUM,
            )
        elif wild:
            yield ("rules", i), f"Rule uses '*' in {', '.join(wild)}.", None


def webhooks_that_fail_open(d: Document) -> Iterator[Found]:
    """KN-S030's findings on one ValidatingWebhookConfiguration or MutatingWebhookConfiguration.

    `failurePolicy` absent is Fail under `admissionregistration.k8s.io/v1` and Ignore under `v1beta1`
    (`SetDefaults_ValidatingWebhook` and `SetDefaults_MutatingWebhook` in kubernetes
    `pkg/apis/admissionregistration/{v1,v1beta1}/defaults.go`), so the version decides what an absent one means.
    A mutating webhook checks nothing, so what fails open is its change. And a webhook whose every rule names
    only an operator's own API groups admits that operator's custom resources: failing open skips their
    validation, which is not the gate on the cluster's own objects that the rule is high for.
    """
    hooks = d.data.get("webhooks")
    if not isinstance(hooks, list):
        return
    group, _, version = d.api_version.rpartition("/")
    ignores_by_default = group == "admissionregistration.k8s.io" and version == "v1beta1"
    for i, hook in enumerate(hooks):
        if not isinstance(hook, dict):
            continue
        policy = hook.get("failurePolicy")
        if policy == "Fail" or (policy is None and not ignores_by_default):
            continue  # absent means Fail under v1, which is the safe default
        name = str(hook.get("name") or f"webhooks[{i}]")
        at = ("webhooks", i, "failurePolicy") if policy is not None else ("webhooks", i)
        if policy not in (None, "Ignore"):
            # Invalid is not the safe default. The API server refuses the object, so the control the
            # manifest describes does not exist at all -- the same stance selectors take (G185).
            yield (
                at,
                f"Webhook '{name}' sets failurePolicy: {policy!r}, which is neither Fail nor Ignore. The API "
                "server refuses this object, so the check it describes is not running at all.",
                None,
            )
            continue
        rules = hook.get("rules")
        own: set[str] = set()
        for rule in rules if isinstance(rules, list) else []:
            named = operator_groups_only(rule.get("apiGroups")) if isinstance(rule, dict) else []
            if not named:
                own = set()
                break
            own.update(named)
        how = (
            "sets failurePolicy: Ignore"
            if policy is not None
            else "sets no failurePolicy, which admissionregistration.k8s.io/v1beta1 defaults to Ignore (v1 "
            "defaults it to Fail)"
        )
        what = (
            "the change it makes is left out without rejecting anything"
            if d.kind == "MutatingWebhookConfiguration"
            else "the check it performs is skipped without rejecting anything"
        )
        message = (
            f"Webhook '{name}' {how}, so the object is admitted whenever this webhook cannot be reached and {what}."
        )
        if own:
            message += (
                f" It admits only objects of {', '.join(sorted(own))}: what is skipped is the validation of those "
                "custom resources, not a gate on the cluster's own objects."
            )
        yield at, message, Severity.MEDIUM if own else None
