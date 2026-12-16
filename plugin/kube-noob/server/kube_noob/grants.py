"""What an RBAC role grants: the built-in roles' documented rules and how a rule matches a request (G534).

Moved out of `kube_noob.attack_paths` so the audit rules can read the same tables posture reads, instead of a
second copy of them (review class 9): before this, posture ranked a binding to the built-in `edit` ClusterRole as
"read every Secret and run pods as any ServiceAccount" while the audit, which reads only the roles in its input,
passed it. This module imports nothing from kube_noob, so `kube_noob.audit` and `kube_noob.attack_paths` can both
import it without a cycle.

The built-in ClusterRoles cluster-admin, admin, edit and view stand in by their documented meaning when a bundle
does not carry them (https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles: edit and admin
can read Secrets and run pods as any ServiceAccount of the namespace; view cannot read Secrets), and so do the two
every aggregated API server binds: ClusterRole system:auth-delegator and Role
kube-system/extension-apiserver-authentication-reader (G276).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

RBAC_GROUP = "rbac.authorization.k8s.io"

# Documented meaning of the user-facing ClusterRoles, used only when the input does not carry them.
BUILTIN_CLUSTER_ROLES: dict[str, list[dict[str, Any]]] = {
    "cluster-admin": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    "admin": [
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch", "create", "update", "delete"]},
        {"apiGroups": [""], "resources": ["pods/exec", "pods/attach"], "verbs": ["create", "get"]},
        {
            "apiGroups": ["", "apps", "batch"],
            "resources": ["pods", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs"],
            "verbs": ["create", "update", "patch", "delete"],
        },
        {"apiGroups": [RBAC_GROUP], "resources": ["roles", "rolebindings"], "verbs": ["create", "update", "patch"]},
    ],
    "edit": [
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch", "create", "update", "delete"]},
        {"apiGroups": [""], "resources": ["pods/exec", "pods/attach"], "verbs": ["create", "get"]},
        {
            "apiGroups": ["", "apps", "batch"],
            "resources": ["pods", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs"],
            "verbs": ["create", "update", "patch", "delete"],
        },
    ],
    "view": [{"apiGroups": ["", "apps", "batch"], "resources": ["pods", "services", "deployments"], "verbs": ["get"]}],
    # What every aggregated API server (metrics-server, kube-prometheus's adapter) binds: create TokenReviews and
    # SubjectAccessReviews, nothing else. On every cluster, so a bundle that binds it is not missing anything (G276).
    "system:auth-delegator": [
        {"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]},
        {"apiGroups": ["authorization.k8s.io"], "resources": ["subjectaccessreviews"], "verbs": ["create"]},
    ],
}
# The one built-in Role in the same position: read the ConfigMap that carries the front proxy's client CA.
BUILTIN_ROLES: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("kube-system", "extension-apiserver-authentication-reader"): [
        {
            "apiGroups": [""],
            "resources": ["configmaps"],
            "resourceNames": ["extension-apiserver-authentication"],
            "verbs": ["get", "list", "watch"],
        }
    ],
}


#: The user-facing ClusterRoles are aggregated: "To add rules to the admin, edit, or view roles, create a ClusterRole
#: with one or more of the following labels" (https://kubernetes.io/docs/reference/access-authn-authz/rbac/
#: #user-facing-roles, read 2026-11-12). The page names one label per role and says nothing about edit feeding admin
#: or view feeding edit, so no such chain is assumed here.
BUILTIN_AGGREGATION: dict[str, list[dict[str, Any]]] = {
    name: [{"matchLabels": {f"rbac.authorization.k8s.io/aggregate-to-{name}": "true"}}]
    for name in ("admin", "edit", "view")
}
RULE_LISTS = ("apiGroups", "resources", "verbs", "resourceNames", "nonResourceURLs")


@dataclass
class RoleBook:
    """Every role's effective rules, and what about each the input cannot show (G273).

    `rules` maps "Role/ns/name" or "ClusterRole/name" to its rules, `None` when the object is not in the input.
    `open` maps a role to why its rules are not the whole answer: an aggregated ClusterRole (its sources are whatever
    the cluster holds), a built-in stand-in, a duplicated name, or `rules` that is not a list.
    """

    rules: dict[str, list[Any]] = field(default_factory=dict)
    open: dict[str, str] = field(default_factory=dict)
    #: Role refs whose `rules` cannot be read at all (not a list): nothing about them is known.
    unreadable: set[str] = field(default_factory=set)
    #: Aggregated ClusterRoles in the input with no rules of their own and no source in it: the scan's notRead.
    empty: set[str] = field(default_factory=set)

    def get(self, ref: str) -> list[Any] | None:
        return self.rules.get(ref)


def _strs(value: Any) -> set[str]:
    return {str(x) for x in value} if isinstance(value, list) else set()


def malformed_rule(rule: Any) -> str | None:
    """Why a rule cannot be read, or None. A scalar where the API requires a list (`verbs: "*"`) read as no verbs at
    all, so a rule granting everything scored nothing (G273)."""
    if not isinstance(rule, dict):
        return f"is a {type(rule).__name__}, not a rule"
    bad = [k for k in RULE_LISTS if k in rule and rule[k] is not None and not isinstance(rule[k], list)]
    return f"{', '.join(bad)} {'is' if len(bad) == 1 else 'are'} not a list" if bad else None


def resource_matches(rule_resources: set[str], requested: str) -> bool:
    """Whether a rule's `resources` cover a requested resource, exactly as the API server decides it: `*`, the exact
    name (subresources included, `pods/exec`), or `*/<subresource>` for any resource's subresource of that name.
    From Kubernetes `pkg/apis/rbac/v1/evaluation_helpers.go` `ResourceMatches`, tag v1.34.0. An exact-name test
    read `*/exec` with `get` as a plain read (G273, N1)."""
    if "*" in rule_resources or requested in rule_resources:
        return True
    if "/" in requested:
        return "*/" + requested.split("/", 1)[1] in rule_resources
    return False


def core_group(groups: set[str]) -> bool:
    return bool(groups & {"", "*"}) or not groups


def reads_secrets(rule: dict[str, Any]) -> bool:
    """True when an RBAC rule lets its holder read Secret objects (get, list or watch, or every verb)."""
    verbs, res, groups = _strs(rule.get("verbs")), _strs(rule.get("resources")), _strs(rule.get("apiGroups"))
    return core_group(groups) and resource_matches(res, "secrets") and bool(verbs & {"*", "get", "list", "watch"})
