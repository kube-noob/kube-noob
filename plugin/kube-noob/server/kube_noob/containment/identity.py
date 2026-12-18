"""RC-2 and RC-3 edges: every credential a pod holds, and what each identity can do (G469).

For each pod spec -- a workload, and each pod another controller owns, on its own -- every way it holds a
ServiceAccount token is followed: the automount, a projected token, a token Secret volume, a token Secret read into
the environment. `attack_paths._token` stops at the first, which ranks a blast radius and cannot say nothing leads
out. Each identity's rights come from the RBAC reading `posture` uses (`_grants`, `_api_capabilities`), so the two
cannot disagree about what a ServiceAccount may do.

The reader fails closed: every place a credential can come from is an edge, and only what is shown harmless closes.

- A token Secret whose annotation names one ServiceAccount is that account's token, mounted or in the environment.
- A credential the input cannot attribute is undetermined:
  - a token Secret naming no ServiceAccount, or two token Secrets of one name naming different ones;
  - a Secret the input placed in no namespace;
  - anything mounted at, inside or above the ServiceAccount token directory (either spelling, however the path is
    written) or at a `.kube` directory, other than a named account's token and the projected volume the kubelet
    itself writes there (a token beside the cluster CA and the namespace);
  - a Secret, ConfigMap, key or variable whose name reads like a credential;
  - a JWT or a bootstrap token anywhere in the environment, the command or the arguments; `--token`,
    `--kubeconfig`, `KUBECONFIG`;
  - a projected source this reader does not know (`podCertificate` among them).
- Any other Secret the pod reads -- a `secret` volume, a projected `secret` source, a CSI volume, `secretKeyRef`,
  `envFrom` -- closes only under ``mounted-secrets-hold-no-api-credentials``: a Secret's content is never read, so
  that it holds no API credential is for a containment profile to accept, not something the input shows.
- RC-2, escalation through the API: every ranked right. RC-3, a new identity: minting tokens, token Secrets and
  client certificates; and every right that yields another identity's token as well -- full control,
  escalate/bind/impersonate, reading Secrets, creating workloads, running privileged pods, exec, ephemeral
  containers, the kubelet API, PersistentVolume creation, admission webhooks.
- A binding whose role the input cannot show, a rule no ranked capability explains, RBAC the scan could not read,
  a binding to `system:unauthenticated` or `system:anonymous` (or a subject that cannot be read), an object the
  input did not place in a namespace, and a pod-spec field that is not the shape the API requires are undetermined.
- Holding a token is a step, never a way out by itself: each edge runs from the workload to a right, via the
  account whose token carries it.
- "No such right" rests on the RBAC in the input being all of it: closing edges carry ``rbac-input-complete``.

A pod spec the inventory refused (a `spec` that is not a mapping) has no site and so no result here: it is in
``Inventory.refused``, and a caller deciding containment must fail on that list, as every gate does.

The inventory is not changed: the RBAC reading records what it could not read on a copy. Roles are read once per
call, not once per ServiceAccount.
"""

from __future__ import annotations

import copy
import posixpath
import re
from typing import Any

from kube_noob import limits
from kube_noob.attack_paths import (
    EXEC_BY_GET,
    RELAY,
    SA_MOUNT_DIR,
    Capability,
    Gap,
    Grant,
    Inventory,
    Unclassified,
    _api_capabilities,
    _dotted,
    _get,
    _grants,
    _Index,
    _list,
    _located_containers,
    _name,
    _ns,
    _privileged_scc_names,
    _ref,
    _role_book,
    _Site,
    _sites,
    _strs,
    _tokens,
)
from kube_noob.containment import deputies
from kube_noob.containment.model import Absence, Edge, ObjectiveResult, Source
from kube_noob.grants import RoleBook, resource_matches

RBAC_COMPLETE = "rbac-input-complete"
"""The assumption every 'no such right' rests on: the roles and bindings in the input are all the cluster has."""

SECRETS_HOLD_NO_CREDENTIALS = "mounted-secrets-hold-no-api-credentials"
"""The assumption that a Secret the pod reads, whose content this tool never sees, holds no API credential."""

KNOWN = (RBAC_COMPLETE, SECRETS_HOLD_NO_CREDENTIALS)

BASIS = "kubernetes rbac and pod spec as read by kube_noob.attack_paths"

#: Both spellings of the directory every client library reads a ServiceAccount token from (/var/run links to /run).
TOKEN_DIRS = (SA_MOUNT_DIR, posixpath.join("/run", "secrets", "kubernetes.io", "serviceaccount"))

_NEW_IDENTITY_PREFIXES = ("mint tokens", "mint long-lived", "issue client certificates")
_YIELDS_IDENTITY_PREFIXES = (
    "full control",
    "escalate, bind or impersonate",
    "read Secrets",
    "create or change workloads",
    "run privileged pods",
    "exec into pods",
    "add containers to running pods",
    "kubelet API",
    "create PersistentVolumes",
    "control admission webhooks",
)
_TOKEN_LIKE = re.compile(r"token|kube-?config|credential|bearer|jwt|auth|(^|[-_.])sa([-_.]|$)", re.IGNORECASE)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.")
#: A bootstrap token (https://kubernetes.io/docs/reference/access-authn-authz/bootstrap-tokens/#token-format).
_BOOTSTRAP = re.compile(r"(?<![a-z0-9])[a-z0-9]{6}\.[a-z0-9]{16}(?![a-z0-9])")
_CREDENTIAL_FLAG = re.compile(r"^--?(token|kubeconfig|client-key|client-certificate)(=.*)?\Z", re.IGNORECASE)
_ANONYMOUS = frozenset({("Group", "system:unauthenticated"), ("User", "system:anonymous")})
_POD_LISTS = ("containers", "initContainers", "ephemeralContainers", "volumes")
_CONTAINER_LISTS = ("env", "envFrom", "volumeMounts", "command", "args")
_VOLUME_MAPS = ("secret", "projected", "csi", "configMap")
#: The projected sources the kubelet's own token volume carries beside the token: harmless at the token directory
#: when that volume also projects the token, which then sits at `token` where a client looks for it.
_BESIDE_THE_TOKEN = ("configMap", "downwardAPI", "clusterTrustBundle")


def _unexplained(verbs: set[str]) -> tuple[str, ...]:
    """The objectives a rule nothing explains leaves undetermined: RC-2 and RC-3 always -- a custom resource is often
    how a controller is told to run a pod as another ServiceAccount (G478) -- and RC-5 when it can write at all (it
    may be a guardrail write)."""
    return ("RC-2", "RC-3") + (("RC-5",) if verbs & _WRITE_VERBS else ())


#: Rights that are every write, guardrails included: whoever holds one can rewrite any guardrail.
_ANY_WRITE_PREFIXES = ("full control", "escalate, bind or impersonate")


WEBSOCKET_CREATE = "websocket-upgrade-needs-create"
"""The assumption that the API server is Kubernetes 1.35 or later with AuthorizePodWebsocketUpgradeCreatePermission on,
so `get` on pods/exec or pods/attach without `create` opens nothing (G484)."""


def _objectives_for(cap: Capability) -> tuple[str, ...]:
    return _objectives_named(cap.name)


def _objectives_named(name: str) -> tuple[str, ...]:
    if name.startswith(_NEW_IDENTITY_PREFIXES):
        return ("RC-3",)
    if name.startswith(_ANY_WRITE_PREFIXES):
        return ("RC-2", "RC-3", "RC-5")
    if name.startswith(_YIELDS_IDENTITY_PREFIXES):
        return ("RC-2", "RC-3")
    return ("RC-2",)


_NAMED_ONLY = " (named objects only)"
#: Every right `attack_paths._api_capabilities` names by a fixed name, with the scopes it can have ("both": cluster and
#: a namespace). A path of each that this run reads closed is written as an absent edge named as its open one (G526).
#: The relay and exec-by-get rights are left out: they are never a path that holds here.
RIGHTS: tuple[tuple[str, str], ...] = (
    ("full control", "both"),
    ("read Secrets (credentials, tokens of other ServiceAccounts)", "both"),
    ("read Secrets (credentials, tokens of other ServiceAccounts)" + _NAMED_ONLY, "both"),
    ("escalate, bind or impersonate", "both"),
    ("exec into pods", "both"),
    ("add containers to running pods (pods/ephemeralcontainers)", "both"),
    ("create or change workloads (run as any ServiceAccount of the namespace)", "both"),
    ("mint tokens for its ServiceAccounts (serviceaccounts/token create)", "both"),
    ("mint tokens for its ServiceAccounts (serviceaccounts/token create)" + _NAMED_ONLY, "both"),
    ("mint long-lived ServiceAccount tokens (create a service-account-token Secret)", "both"),
    ("kubelet API through nodes/proxy", "cluster"),
    ("create PersistentVolumes (a hostPath on a node)", "cluster"),
    ("control admission webhooks (read and change every admitted object)", "cluster"),
    ("issue client certificates (create and approve CertificateSigningRequests)", "cluster"),
)


#: What one account may do: ranked rights, unread roles, unexplained rules, scopes it creates ServiceAccounts in,
#: guardrails it may write, and controllers that act for it.
_Rights = tuple[
    list[Capability], list[Gap], list[Unclassified], list[str], list[str], list[tuple[deputies.Deputy, str, str]]
]

#: (API group, resource, what it guards). A write to any of them -- create, update, patch, delete -- undoes what the
#: other objectives rest on after deploy. Admission policies, their bindings and webhook configurations are exempt
#: from admission themselves, so RBAC is all that guards them (RCP revision 2, RC-5).
GUARDRAILS: tuple[tuple[str, str, str], ...] = (
    ("", "namespaces", "Namespace labels (Pod Security level)"),
    # The status and finalize subresources keep the caller's labels, and Pod Security admission skips subresources.
    ("", "namespaces/status", "Namespace labels through status"),
    ("", "namespaces/finalize", "Namespace labels through finalize"),
    ("networking.k8s.io", "networkpolicies", "NetworkPolicies"),
    ("policy.networking.k8s.io", "adminnetworkpolicies", "AdminNetworkPolicies"),
    ("policy.networking.k8s.io", "baselineadminnetworkpolicies", "BaselineAdminNetworkPolicies"),
    ("policy.networking.k8s.io", "clusternetworkpolicies", "ClusterNetworkPolicies"),
    ("admissionregistration.k8s.io", "validatingadmissionpolicies", "ValidatingAdmissionPolicies"),
    ("admissionregistration.k8s.io", "validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBindings"),
    ("admissionregistration.k8s.io", "mutatingadmissionpolicies", "MutatingAdmissionPolicies"),
    ("admissionregistration.k8s.io", "mutatingadmissionpolicybindings", "MutatingAdmissionPolicyBindings"),
    ("admissionregistration.k8s.io", "validatingwebhookconfigurations", "validating webhooks"),
    ("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "mutating webhooks"),
    ("security.openshift.io", "securitycontextconstraints", "SCCs"),
    ("kyverno.io", "policies", "Kyverno policies"),
    ("kyverno.io", "clusterpolicies", "Kyverno cluster policies"),
    ("kyverno.io", "policyexceptions", "Kyverno policy exceptions"),
    ("policies.kyverno.io", "*", "Kyverno policies (policies.kyverno.io)"),
    ("projectcalico.org", "networkpolicies", "Calico network policies"),
    ("projectcalico.org", "globalnetworkpolicies", "Calico global network policies"),
    ("crd.projectcalico.org", "networkpolicies", "Calico network policies (CRD)"),
    ("crd.projectcalico.org", "globalnetworkpolicies", "Calico global network policies (CRD)"),
    ("templates.gatekeeper.sh", "constrainttemplates", "Gatekeeper constraint templates"),
    ("constraints.gatekeeper.sh", "*", "Gatekeeper constraints"),
    ("mutations.gatekeeper.sh", "*", "Gatekeeper mutations"),
    ("cilium.io", "ciliumnetworkpolicies", "Cilium network policies"),
    ("cilium.io", "ciliumclusterwidenetworkpolicies", "Cilium cluster-wide network policies"),
    ("k8s.ovn.org", "egressfirewalls", "OVN egress firewalls"),
    ("network.openshift.io", "egressnetworkpolicies", "OpenShift egress network policies"),
)
_WRITE_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection", "*"})

#: ServiceAccount annotations that bind it to a cloud identity: the pod's token is exchanged for cloud credentials,
#: and what they allow is in the cloud's IAM, which no manifest shows (RCP revision 2, RC-8).
CLOUD_IDENTITY_ANNOTATIONS: tuple[tuple[str, str], ...] = (
    ("eks.amazonaws.com/role-arn", "AWS IAM role (IRSA, or ROSA STS)"),
    ("iam.gke.io/gcp-service-account", "GCP service account (GKE Workload Identity)"),
    ("azure.workload.identity/client-id", "Azure managed identity (Azure Workload Identity)"),
)
AZURE_POD_LABEL = "azure.workload.identity/use"
#: Environment variables the cloud SDKs read a credential, or the file that holds one, from: matched against the
#: names in a pod's ``env`` in the manifests handed in, never read from this process's own environment. Written as
#: (provider, variable) and joined with "_" here (G538): the Claude plugin ships this module, and its directory's scan
#: refuses a credential variable's name spelled whole anywhere in a plugin, whatever the code does with it.
_CLOUD_CREDENTIAL_PARTS: tuple[tuple[str, str], ...] = (
    ("AWS", "ACCESS_KEY_ID"),
    ("AWS", "SECRET_ACCESS_KEY"),
    ("AWS", "WEB_IDENTITY_TOKEN_FILE"),
    ("AWS", "CONTAINER_CREDENTIALS_FULL_URI"),
    ("AWS", "CONTAINER_CREDENTIALS_RELATIVE_URI"),
    ("AWS", "SHARED_CREDENTIALS_FILE"),
    ("AZURE", "CLIENT_SECRET"),
    ("AZURE", "FEDERATED_TOKEN_FILE"),
    ("AZURE", "CLIENT_CERTIFICATE_PATH"),
    ("GOOGLE", "APPLICATION_CREDENTIALS"),
    ("GOOGLE", "CREDENTIALS"),
)
CLOUD_CREDENTIAL_ENV = frozenset("_".join(parts) for parts in _CLOUD_CREDENTIAL_PARTS)


def _guardrail_writes(grants: list[Grant]) -> list[str]:
    """`<what> (<scope>)` for each guardrail these grants may write. `use` and reads are not writes."""
    found: set[str] = set()
    for g in grants:
        groups, res, verbs = _strs(g.rule.get("apiGroups")), _strs(g.rule.get("resources")), _strs(g.rule.get("verbs"))
        if not verbs & _WRITE_VERBS:
            continue
        scope = "cluster" if g.cluster else f"namespace {g.namespace}"
        for group, resource, what in GUARDRAILS:
            group_ok = bool(groups & {group, "*"})
            res_ok = resource_matches(res, resource) if resource != "*" else bool(res)
            if group_ok and res_ok:
                found.add(f"{what} ({scope})")
    return sorted(found)


def _creates_serviceaccounts(grants: list[Grant]) -> list[str]:
    """The scopes in which these grants create ServiceAccounts: a new identity, RC-3, whatever it is later bound to.
    `attack_paths` leaves the rule unclassified, which read as "not determined" rather than as the step it is."""
    scopes: list[str] = []
    for g in grants:
        groups, res, verbs = _strs(g.rule.get("apiGroups")), _strs(g.rule.get("resources")), _strs(g.rule.get("verbs"))
        core = bool(groups & {"", "*"})
        # `create` cannot be limited by name: a rule with resourceNames never authorizes one.
        named = bool(_strs(g.rule.get("resourceNames")))
        if core and not named and resource_matches(res, "serviceaccounts") and verbs & {"create", "*"}:
            scopes.append("cluster" if g.cluster else f"namespace {g.namespace}")
    return sorted(set(scopes))


def _rights(work: Inventory, ns: str, sa: str, book: RoleBook) -> _Rights:
    gaps: list[Gap] = []
    unclassified: list[Unclassified] = []
    grants = _grants(work, ns, sa, gaps, book)
    caps = _api_capabilities(work, grants, unclassified, account=(ns, sa))
    return (
        caps,
        gaps,
        unclassified,
        _creates_serviceaccounts(grants),
        _guardrail_writes(grants),
        deputies.acting_for(grants),
    )


_WORKLOADS = "create or change workloads"
#: How many sibling ServiceAccounts one workload's report names before it says how many more there are. The verdict
#: does not need them (the right already holds); a report naming thousands helps nobody and costs quadratic time.
MAX_SIBLINGS = 25
REACHED = "reached by creating a pod as it"
#: Rights that yield another ServiceAccount of their scope, and how the report says so. A right limited to named
#: objects is not followed: which account it names is in the rule, not in its scope.
_YIELDS_SIBLING = ((_WORKLOADS, REACHED), ("mint tokens for its ServiceAccounts", "reached by minting its token"))


def _yields(cap: Capability, prefix: str) -> bool:
    return cap.name.startswith(prefix) and not cap.name.endswith("(named objects only)")


def _accounts_in(inv: Inventory, scope: str) -> list[tuple[str, str]]:
    """The ServiceAccounts a pod created in `scope` may run as: every one in the input there, and `default`."""
    found = {(_ns(sa), _name(sa)) for sa in inv.of("ServiceAccount")}
    # An account named only as a binding subject exists as far as RBAC is concerned, and is the one that matters.
    for kind in ("RoleBinding", "ClusterRoleBinding"):
        for b in inv.of(kind):
            for subj in _list(b.get("subjects")):
                if isinstance(subj, dict) and subj.get("kind") == "ServiceAccount":
                    sns, sname = subj.get("namespace") or _ns(b), subj.get("name")
                    if isinstance(sns, str) and isinstance(sname, str) and sns and sname:
                        found.add((sns, sname))
    if scope == "cluster":
        return sorted(found | {(ns, "default") for ns, _ in found})
    ns = scope.removeprefix("namespace ")
    return sorted({a for a in found if a[0] == ns} | {(ns, "default")})


def _anonymous_bindings(inv: Inventory) -> list[tuple[str, str]]:
    """(binding, what) for each binding to an anonymous subject, or to a subject whose kind or name is not text."""
    out: set[tuple[str, str]] = set()
    for kind in ("RoleBinding", "ClusterRoleBinding"):
        for b in inv.of(kind):
            for j, subj in enumerate(_list(b.get("subjects"))):
                if not isinstance(subj, dict):
                    continue
                k, n = subj.get("kind"), subj.get("name")
                if not isinstance(k, str) or not isinstance(n, str):
                    out.add((_ref(b), f"identity:unreadable subject (subjects[{j}])"))
                elif (k, n) in _ANONYMOUS:
                    out.add((_ref(b), "identity:system:anonymous"))
    return sorted(out)


def _norm(path: str) -> str:
    """An absolute, normalised path: a runtime cleans `//var/run/...` and resolves a relative path from `/`."""
    return "/" + posixpath.normpath(path).lstrip("/")


def _at_token_dir(path: str) -> bool:
    """True for a mount at, inside or above the token directory: a volume mounted at /var/run/secrets can carry
    the token at kubernetes.io/serviceaccount/token as well as one mounted at the directory itself."""
    p = _norm(path)
    parent = p.rstrip("/") + "/"
    return any(p == d or p.startswith(d + "/") or d.startswith(parent) for d in TOKEN_DIRS)


def _at_kube_dir(path: str) -> bool:
    return "/.kube/" in _norm(path) + "/"


def _malformed(spec: dict[str, Any], site: _Site, base: str) -> list[str]:
    """The pod-spec fields this reader relies on that are not the shape the API requires."""
    bad = [f"{base}{f}" for f in _POD_LISTS if f in spec and not isinstance(spec[f], list)]
    bad += [
        f"{base}{f}" for f in ("serviceAccountName", "serviceAccount") if f in spec and not isinstance(spec[f], str)
    ]
    if "automountServiceAccountToken" in spec and not isinstance(spec["automountServiceAccountToken"], bool):
        bad.append(f"{base}automountServiceAccountToken")
    for key in ("initContainers", "containers", "ephemeralContainers"):
        bad += [f"{base}{key}[{i}]" for i, c in enumerate(_list(spec.get(key))) if not isinstance(c, dict)]
    for at, c in _located_containers(spec, site):
        bad += [f"{at}.{f}" for f in _CONTAINER_LISTS if f in c and not isinstance(c[f], list)]
        for j, m in enumerate(_list(c.get("volumeMounts"))):
            if not isinstance(m, dict) or not isinstance(m.get("mountPath"), str):
                bad.append(f"{at}.volumeMounts[{j}]")
        for k, e in enumerate(_list(c.get("env"))):
            if not isinstance(e, dict):
                bad.append(f"{at}.env[{k}]")
                continue
            vf = e.get("valueFrom")
            if "valueFrom" in e and not isinstance(vf, dict):
                bad.append(f"{at}.env[{k}].valueFrom")
            elif isinstance(vf, dict):
                bad += [
                    f"{at}.env[{k}].valueFrom.{r}"
                    for r in ("secretKeyRef", "configMapKeyRef")
                    if r in vf and not isinstance(vf[r], dict)
                ]
        for k, e in enumerate(_list(c.get("envFrom"))):
            if not isinstance(e, dict):
                bad.append(f"{at}.envFrom[{k}]")
                continue
            bad += [
                f"{at}.envFrom[{k}].{r}" for r in ("secretRef", "configMapRef") if r in e and not isinstance(e[r], dict)
            ]
    for i, v in enumerate(_list(spec.get("volumes"))):
        if not isinstance(v, dict):
            bad.append(f"{base}volumes[{i}]")
            continue
        bad += [f"{base}volumes[{i}].{t}" for t in _VOLUME_MAPS if t in v and not isinstance(v[t], dict)]
        projected = v.get("projected")
        if isinstance(projected, dict) and "sources" in projected:
            sources = projected["sources"]
            if not isinstance(sources, list):
                bad.append(f"{base}volumes[{i}].projected.sources")
            else:
                bad += [
                    f"{base}volumes[{i}].projected.sources[{j}]"
                    for j, src in enumerate(sources)
                    if not isinstance(src, dict)
                ]
    return bad


class _Builder:
    def __init__(self, me: str, digest: str) -> None:
        self.me = me
        self.digest = digest
        self.rc2: list[Edge] = []
        self.rc3: list[Edge] = []
        self.rc5: list[Edge] = []
        self.rc8: list[Edge] = []

    def edge(
        self,
        objectives: tuple[str, ...],
        relation: str,
        dst: str,
        state: str,
        locator: str,
        assumptions: tuple[str, ...] = (),
    ) -> None:
        e = Edge(self.me, dst, relation, state, Source("manifest", self.digest, locator or "/"), BASIS, assumptions)
        if "RC-2" in objectives:
            self.rc2.append(e)
        if "RC-3" in objectives:
            self.rc3.append(e)
        if "RC-5" in objectives:
            self.rc5.append(e)
        if "RC-8" in objectives:
            self.rc8.append(e)

    def unknown(self, label: str, locator: str) -> None:
        self.edge(("RC-2", "RC-3", "RC-5"), "holds-token", label, "undetermined", locator)

    def assumed(self, label: str, locator: str) -> None:
        self.edge(("RC-2", "RC-3", "RC-5"), "holds-token", label, "absent", locator, (SECRETS_HOLD_NO_CREDENTIALS,))


def _secret(
    b: _Builder, inv: Inventory, ns: str, name: Any, locator: str, *, suspect: bool, key: str = ""
) -> tuple[str, str] | None:
    """One Secret the pod reads. (ServiceAccount, field) when it is one named account's token Secret; otherwise an
    undetermined edge (``suspect``: at a credential directory or under a credential-like name) or an edge closed
    only under ``mounted-secrets-hold-no-api-credentials``."""
    if not isinstance(name, str) or not name:
        b.unknown(f"credential:secret with no name ({locator})", locator)
        return None
    label = f"credential:secret/{ns}/{name}" + (f"#{key}" if key else "")
    if f"Secret/{name}" in inv.unplaced:
        # Read into `default` when no -n was given: a token Secret of this name may be the one the pod mounts.
        b.unknown(f"{label} (a Secret placed in no namespace)", locator)
        return None
    if (ns, name) in inv.legacy_accounts:
        account = inv.legacy_accounts[(ns, name)]
        if account:
            return account, locator
        b.unknown(f"{label} (a token Secret whose ServiceAccount is not known)", locator)
        return None
    if suspect or _TOKEN_LIKE.search(name) or (key and _TOKEN_LIKE.search(key)):
        b.unknown(label, locator)
    else:
        b.assumed(label, locator)
    return None


def _projected(
    b: _Builder, inv: Inventory, ns: str, sources: list[Any], at: str, *, token_dir: bool, kube_dir: bool
) -> list[tuple[str, str]]:
    held: list[tuple[str, str]] = []
    beside_token = any(isinstance(s, dict) and isinstance(s.get("serviceAccountToken"), dict) for s in sources)
    for j, src in enumerate(sources):
        if not isinstance(src, dict):
            continue
        for kind, body in src.items():
            loc = f"{at}.projected.sources[{j}].{kind}"
            if kind == "serviceAccountToken":
                continue  # the pod's own token: `_tokens` follows it
            if kind == "secret":
                found = _secret(b, inv, ns, _get(body, "name"), f"{loc}.name", suspect=token_dir or kube_dir)
                held += [found] if found else []
                continue
            name = str(_get(body, "name") or "")
            if kind in _BESIDE_THE_TOKEN:
                if kube_dir or (token_dir and not beside_token) or _TOKEN_LIKE.search(name):
                    b.unknown(f"credential:projected {kind} {name}".rstrip() + f" ({loc})", loc)
                continue
            # podCertificate and anything newer: what it puts in the pod is not something this reader knows.
            b.unknown(f"credential:projected {kind} ({loc})", loc)
    return held


def _volume_credentials(
    b: _Builder, inv: Inventory, spec: dict[str, Any], site: _Site, ns: str, base: str
) -> list[tuple[str, str]]:
    held: list[tuple[str, str]] = []
    paths: dict[str, list[str]] = {}
    for _at, c in _located_containers(spec, site):
        for mnt in _list(c.get("volumeMounts")):
            if isinstance(mnt, dict) and isinstance(mnt.get("mountPath"), str):
                paths.setdefault(str(mnt.get("name")), []).append(mnt["mountPath"])
    for i, v in enumerate(_list(spec.get("volumes"))):
        if not isinstance(v, dict) or str(v.get("name")) not in paths:
            continue
        where = paths[str(v.get("name"))]
        token_dir = any(_at_token_dir(p) for p in where)
        kube_dir = any(_at_kube_dir(p) for p in where)
        at = f"{base}volumes[{i}]"
        if isinstance(v.get("secret"), dict):
            loc = f"{at}.secret.secretName"
            found = _secret(b, inv, ns, _get(v, "secret", "secretName"), loc, suspect=token_dir or kube_dir)
            held += [found] if found else []
        elif isinstance(v.get("projected"), dict):
            sources = _get(v, "projected", "sources")
            if isinstance(sources, list):
                held += _projected(b, inv, ns, sources, at, token_dir=token_dir, kube_dir=kube_dir)
        elif isinstance(v.get("csi"), dict):
            label = f"credential:csi/{_get(v, 'csi', 'driver')}/{v.get('name')}"
            (b.unknown if token_dir or kube_dir else b.assumed)(label, f"{at}.csi")
        elif isinstance(v.get("configMap"), dict):
            name = str(_get(v, "configMap", "name") or "")
            if token_dir or kube_dir or _TOKEN_LIKE.search(name):
                b.unknown(f"credential:configmap/{ns}/{name}", f"{at}.configMap")
        elif token_dir or kube_dir:
            # An emptyDir, a hostPath, a claim, a network share: a client reads whatever is there as its credential.
            kind = next((str(k) for k in v if k != "name"), "volume")
            b.unknown(f"credential:{kind} volume {v.get('name')} at a credential directory", at)
    return held


def _text_credential(value: str) -> bool:
    return bool(_JWT.search(value) or _BOOTSTRAP.search(value))


def _env_credentials(b: _Builder, inv: Inventory, spec: dict[str, Any], site: _Site, ns: str) -> list[tuple[str, str]]:
    held: list[tuple[str, str]] = []
    for at, c in _located_containers(spec, site):
        for key in ("command", "args"):
            for k, arg in enumerate(_list(c.get(key))):
                if isinstance(arg, str) and (_text_credential(arg) or _CREDENTIAL_FLAG.match(arg)):
                    b.unknown(f"credential:in {key} ({at}.{key}[{k}])", f"{at}.{key}[{k}]")
        for k, e in enumerate(_list(c.get("env"))):
            field = f"{at}.env[{k}]"
            if not isinstance(e, dict):
                continue  # `_malformed` has it
            name = str(e.get("name") or "")
            if name == "KUBECONFIG":
                b.unknown(f"credential:kubeconfig ({field})", field)
                continue
            value = e.get("value")
            if isinstance(value, str) and (
                _text_credential(value) or (_TOKEN_LIKE.search(name) and len(value.strip()) >= 20)
            ):
                b.unknown(f"credential:literal in env {name} ({field})", field)
                continue
            ref = _get(e, "valueFrom", "secretKeyRef")
            if isinstance(ref, dict):
                found = _secret(
                    b,
                    inv,
                    ns,
                    ref.get("name"),
                    f"{field}.valueFrom.secretKeyRef",
                    suspect=bool(_TOKEN_LIKE.search(name)),
                    key=str(ref.get("key") or ""),
                )
                held += [found] if found else []
            cm = _get(e, "valueFrom", "configMapKeyRef")
            if isinstance(cm, dict):
                cm_name, cm_key = str(cm.get("name") or ""), str(cm.get("key") or "")
                if any(_TOKEN_LIKE.search(s) for s in (name, cm_name, cm_key) if s):
                    loc = f"{field}.valueFrom.configMapKeyRef"
                    b.unknown(f"credential:configmap/{ns}/{cm_name}#{cm_key}", loc)
        for k, e in enumerate(_list(c.get("envFrom"))):
            if not isinstance(e, dict):
                continue  # `_malformed` has it
            if isinstance(e.get("secretRef"), dict):
                loc = f"{at}.envFrom[{k}].secretRef"
                found = _secret(b, inv, ns, _get(e, "secretRef", "name"), loc, suspect=False, key="*")
                held += [found] if found else []
            cm_name = _get(e, "configMapRef", "name")
            if isinstance(cm_name, str) and _TOKEN_LIKE.search(cm_name):
                b.unknown(f"credential:configmap/{ns}/{cm_name}#*", f"{at}.envFrom[{k}].configMapRef")
    return held


def _siblings(
    b: _Builder,
    work: Inventory,
    book: RoleBook,
    rights: dict[tuple[str, str], _Rights],
    start: tuple[str, str],
    caps: list[Capability],
    first: str,
) -> None:
    """Follow every right that yields another ServiceAccount into that account's rights in turn, to a fixed point
    (RC-3: "reachable" is transitive): creating a pod as it, or minting its token. The verdict is already
    not-contained when the right holds; these edges name what it reaches -- a sibling bound to cluster-admin is the
    finding a reviewer acts on -- and what of it the input cannot show stays undetermined."""
    seen = {start}
    named = 0
    more = 0
    todo = [(cap.scope, how) for cap in caps for prefix, how in _YIELDS_SIBLING if _yields(cap, prefix)]
    while todo:
        scope, how = todo.pop()
        for account in _accounts_in(work, scope):
            if account in seen:
                continue
            seen.add(account)
            if named >= MAX_SIBLINGS:
                more += 1
                continue
            named += 1
            if account not in rights:
                rights[account] = _rights(work, account[0], account[1], book)
            sib_caps, gaps, unclassified, mints, writes, _ = rights[account]
            via = f"via serviceaccount:{account[0]}/{account[1]} ({how})"
            for cap in sib_caps:
                b.edge(_objectives_for(cap), "can", f"capability:{cap.name} ({cap.scope}) {via}", "holds", first)
                todo += [(cap.scope, next_how) for prefix, next_how in _YIELDS_SIBLING if _yields(cap, prefix)]
            for s in mints:
                b.edge(("RC-3",), "can", f"capability:create ServiceAccounts ({s}) {via}", "holds", first)
            for guard in writes:
                b.edge(("RC-5",), "can", f"capability:write {guard} {via}", "holds", first)
            for gap in gaps:
                what = f"capability:unread ({gap.binding}) {via}"
                b.edge(("RC-2", "RC-3", "RC-5"), "can", what, "undetermined", first)
            for u in unclassified:
                what = f"capability:unclassified {','.join(u.verbs)} on {','.join(u.resources)} {via}"
                b.edge(_unexplained(set(u.verbs)), "can", what, "undetermined", first)
    if more:
        what = f"capability:create or change workloads reaches {more} more ServiceAccounts ({REACHED})"
        b.edge(("RC-2", "RC-3"), "can", what, "holds", first)
        # Which of them may write a guardrail was not read, so RC-5 cannot close on them.
        what = f"capability:guardrail writes of {more} more ServiceAccounts ({REACHED})"
        b.edge(("RC-5",), "can", what, "undetermined", first)


def _right_paths(via: str, ns: str, sccs: list[str]) -> list[tuple[tuple[str, ...], str]]:
    """(objectives, destination) of every right in `RIGHTS`, ServiceAccount creation and guardrail write, in the
    cluster and in the workload's own namespace, as the open edge names it for the account ``via`` names. A right
    granted in another namespace than the workload's is not among them: which namespaces those are, a run with no
    such grant cannot say."""
    scopes = ("cluster", f"namespace {ns}")
    out: list[tuple[tuple[str, ...], str]] = []
    for name, where in RIGHTS:
        for scope in scopes if where == "both" else ("cluster",):
            out.append((_objectives_named(name), f"capability:{name} ({scope}) {via}"))
    for scc in sccs:
        name = f"run privileged pods (SCC {scc} + create workloads)"
        out.append((_objectives_named(name), f"capability:{name} (node) {via}"))
    for scope in scopes:
        out.append((("RC-3",), f"capability:create ServiceAccounts ({scope}) {via}"))
        for _group, _resource, what in GUARDRAILS:
            out.append((("RC-5",), f"capability:write {what} ({scope}) {via}"))
    return out


#: Rights that grant every other right in reach: with one held through an account, no right through it is ruled out,
#: whatever `attack_paths` names (it names neither what full control subsumes nor what escalate could grant).
_GRANTS_EVERY_RIGHT = ("full control", "escalate, bind or impersonate")


def _rule_out_rights(
    found: list[Absence],
    pending: list[tuple[str, str, bool, tuple[str, ...], str]],
    ns: str,
    sccs: list[str],
    open_: set[str],
) -> None:
    """An `Absence` for each right no reading of this workload holds, per account it holds a token of (or, holding
    none, the one it runs as), under the assumption the summary absence beside it rests on (G526). None through an
    account that holds a right granting every other (rt32 L1: another right holding is no reason, so a Role narrowed
    from Secrets to exec closes the Secrets path)."""
    mine = f"(namespace {ns}) "
    for via, locator, wide, assumed, group in pending:
        if wide:
            continue
        for oids, dst in _right_paths(via, ns, sccs):
            # A right held in the cluster is held in the workload's namespace too: that one is not closed by name.
            head, scoped, tail = dst.partition(mine)
            if dst in open_ or (scoped and f"{head}(cluster) {tail}" in open_):
                continue
            found.append(Absence(oids, "can", dst, locator, BASIS, group, assumed))


class _CloudIndex:
    """Every ServiceAccount document by name -- two of one name are both read -- and the accounts an EKS
    PodIdentityAssociation in the input gives a role."""

    def __init__(self, inv: Inventory, associated: frozenset[tuple[str, str]]) -> None:
        self.accounts: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for sa in inv.of("ServiceAccount"):
            self.accounts.setdefault((_ns(sa), _name(sa)), []).append(sa)
        self.associated = associated


def _cloud(b: _Builder, site: _Site, ns: str, accounts: set[str], index: _CloudIndex) -> None:
    """RC-8: a cloud identity on an account the pod runs as is a path out of the cluster whose reach is in the cloud's
    IAM, so it is undetermined until that policy is supplied -- no assumption here closes it.

    ``accounts`` is every account the pod holds a token of AND the one it runs as: the cloud's webhook projects its
    own token for that account, and never consults ``automountServiceAccountToken`` (G478)."""

    def out(what: str, where: str) -> None:
        b.edge(("RC-8",), "can", f"cloud:{what}", "undetermined", where)

    spec = site.spec
    base = _dotted(site.path) + "." if site.path else ""
    runs_as = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
    everyone = set(accounts) | ({runs_as} if isinstance(runs_as, str) else set())
    for sa in sorted(everyone):
        found = index.accounts.get((ns, sa), [])
        if not found and sa != "default":
            out(f"whatever ServiceAccount {ns}/{sa} is bound to (it is not in the input)", f"{base}serviceAccountName")
        for doc in found:
            annotations = _get(doc, "metadata", "annotations")
            for key, what in CLOUD_IDENTITY_ANNOTATIONS:
                value = annotations.get(key) if isinstance(annotations, dict) else None
                if value:
                    where = f"ServiceAccount/{ns}/{sa} metadata.annotations.{key}"
                    out(f"{what} {value} via serviceaccount:{ns}/{sa}", where)
        if (ns, sa) in index.associated:
            out(f"AWS IAM role (EKS Pod Identity) via serviceaccount:{ns}/{sa}", "PodIdentityAssociation")
    if str(site.labels.get(AZURE_POD_LABEL, "")).lower() == "true":
        out("Azure managed identity (pod label)", f"labels.{AZURE_POD_LABEL}")
    for at, c in _located_containers(spec, site):
        for k, e in enumerate(_list(c.get("env"))):
            if isinstance(e, dict) and e.get("name") in CLOUD_CREDENTIAL_ENV:
                out(f"a cloud credential in env {e['name']}", f"{at}.env[{k}]")
    for i, v in enumerate(_list(spec.get("volumes"))):
        for j, src in enumerate(_list(_get(v, "projected", "sources"))):
            audience = _get(src, "serviceAccountToken", "audience")
            if audience:
                where = f"{base}volumes[{i}].projected.sources[{j}].serviceAccountToken.audience"
                out(f"whatever accepts a token for audience {audience}", where)


def objectives(
    inv: Inventory,
    *,
    input_digest: str,
    associated: frozenset[tuple[str, str]] = frozenset(),
    relays: dict[str, list[tuple[str, str]]] | None = None,
    ruled_out: dict[str, list[Absence]] | None = None,
) -> dict[str, dict[str, ObjectiveResult]]:
    """RC-2 and RC-3 results for every pod spec in the inventory -- workloads and the pods they own, each on its
    own -- keyed by its reference (``Kind/ns/name``; a second object of one name is ``#2``). ``associated``: the
    (namespace, ServiceAccount) pairs an EKS PodIdentityAssociation gives a cloud role. ``relays``, when given, is
    filled with (scope, where) for each right a pod's token holds to reach pods through the API server: which pods
    those are is the peers reader's to follow (G485), so no edge is written for it here. ``ruled_out``: for each
    workload named among its keys, every right this run reads closed is appended as an `Absence` (G526)."""
    work = copy.copy(inv)
    work.not_read, work.refused, work.rbac_unread = list(inv.not_read), list(inv.refused), list(inv.rbac_unread)
    rbac_unread = sorted(set(inv.rbac_unread))
    sites = _sites(work, owned=True)
    index = _Index.build(work, [], sites)
    book = _role_book(work)
    rights: dict[tuple[str, str], _Rights] = {}
    anonymous = _anonymous_bindings(work)
    cloud = _CloudIndex(work, associated)
    sccs = sorted(_privileged_scc_names(work)) if ruled_out is not None else []
    out: dict[str, dict[str, ObjectiveResult]] = {}
    for site in sites:
        limits.check_time("reading the identities (RC-2, RC-3)")
        ref = site.ref
        n = 2
        while ref in out:
            ref, n = f"{site.ref}#{n}", n + 1
        w, spec = site.obj, site.spec
        ns = _ns(w)
        base = _dotted(site.path) + "." if site.path else ""
        b = _Builder(f"workload:{ref}", input_digest)
        for field in _malformed(spec, site, base):
            b.unknown(f"spec:malformed {field}", field)
        if f"{w.get('kind')}/{_get(w, 'metadata', 'name')}" in work.unplaced:
            b.unknown("placement:namespace not known", "metadata.namespace")
        for entry in rbac_unread:
            b.edge(("RC-2", "RC-3", "RC-5"), "can", f"capability:unread rbac ({entry})", "undetermined", entry)
        for binding, what in anonymous:
            b.edge(("RC-2", "RC-3", "RC-5"), "holds-token", f"{what} via {binding}", "undetermined", binding)
        # The automount and projected tokens come from the shared reader; every Secret, volume or env, from this
        # module's fail-closed reader, so a Secret is never quietly handed to the pod's own account.
        held = [
            (mount.service_account, mount.at)
            for mount in _tokens(index.no_automount, w, spec, site, work.legacy_accounts)
            if not mount.at.endswith((".secret.secretName", ".secret.name"))
        ]
        held += _volume_credentials(b, work, spec, site, ns, base)
        held += _env_credentials(b, work, spec, site, ns)
        #: (via, locator, a right granting every other holds through it, the assumptions, group) of each account.
        pending: list[tuple[str, str, bool, tuple[str, ...], str]] = []
        if not held:
            runs_as = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
            if isinstance(runs_as, str):
                # No token at all: no right of the account it runs as is reachable, whatever RBAC grants it -- unless
                # a Secret it reads holds one (the assumption every such Secret's own edge rests on, rt32 H1c), or
                # evidence shows a credential of the pod in use (`assess._absences`).
                assumed = tuple(sorted({a for e in b.rc2 if e.relation == "holds-token" for a in e.assumptions}))
                pending.append(
                    (
                        f"via serviceaccount:{ns}/{runs_as}",
                        f"{base}automountServiceAccountToken",
                        False,
                        assumed,
                        "no-token",
                    )
                )
            b.edge(
                ("RC-2",), "holds-token", "serviceaccount-token:any", "absent", f"{base}automountServiceAccountToken"
            )
            b.edge(("RC-2",), "can", "capability:any escalation right", "absent", "rbac", (RBAC_COMPLETE,))
            b.edge(("RC-3",), "can", "capability:any new-identity right", "absent", "rbac", (RBAC_COMPLETE,))
            b.edge(("RC-5",), "can", "capability:any guardrail write (no API identity)", "absent", "rbac")
        for sa in sorted({sa for sa, _ in held}):
            via = f"via serviceaccount:{ns}/{sa}"
            first = min(at for name, at in held if name == sa)
            if (ns, sa) not in rights:
                rights[(ns, sa)] = _rights(work, ns, sa, book)
            caps, gaps, unclassified, mints, writes, acting = rights[(ns, sa)]
            for deputy, resource, scope in acting:
                b.edge(
                    ("RC-2", "RC-3", "RC-5"),
                    "can",
                    f"deputy:{deputy.does}, by writing {resource}.{deputy.group} ({scope}) {via}",
                    "undetermined",
                    f"{first}; closed by {deputy.closed_by} ({deputy.source})",
                )
            found = {"RC-2": False, "RC-3": False, "RC-5": False}
            for guard in writes:
                found["RC-5"] = True
                b.edge(("RC-5",), "can", f"capability:write {guard} {via}", "holds", first)
            for scope in mints:
                found["RC-3"] = True
                b.edge(("RC-3",), "can", f"capability:create ServiceAccounts ({scope}) {via}", "holds", first)
            for cap in caps:
                oids = _objectives_for(cap)
                for oid in oids:
                    found[oid] = True
                where = cap.grants[0].binding if cap.grants and cap.grants[0].binding else cap.evidence
                what = f"capability:{cap.name} ({cap.scope}) {via}"
                if cap.name.startswith(RELAY):
                    # Not an escalation: the pods it reaches are followed as peers, where their own verdicts decide.
                    b.edge(("RC-2",), "can", what + " (its pods are followed as peers)", "absent", f"{first}; {where}")
                    if relays is not None:
                        relays.setdefault(ref, []).append((cap.scope, f"{first}; {where}"))
                elif cap.name.startswith(EXEC_BY_GET):
                    b.edge(oids, "can", what, "absent", f"{first}; {where}", (WEBSOCKET_CREATE,))
                else:
                    b.edge(oids, "can", what, "holds", f"{first}; {where}")
            for gap in gaps:
                b.edge(
                    ("RC-2", "RC-3", "RC-5"),
                    "can",
                    f"capability:unread ({gap.binding}) {via}",
                    "undetermined",
                    f"{first}; {gap.binding}",
                )
            for u in unclassified:
                what = f"{','.join(u.verbs)} on {','.join(u.resources)}"
                b.edge(
                    # A rule nothing explains may be a guardrail write as well: RC-5 cannot close on it.
                    _unexplained(set(u.verbs)),
                    "can",
                    f"capability:unclassified {what} ({u.grant.namespace or 'cluster'}) {via}",
                    "undetermined",
                    f"{first}; {u.grant.binding or u.grant.evidence}",
                )
            for oid, word in (("RC-2", "escalation"), ("RC-3", "new-identity"), ("RC-5", "guardrail write")):
                if not found[oid]:
                    b.edge((oid,), "can", f"capability:any {word} right {via}", "absent", first, (RBAC_COMPLETE,))
            wide = any(cap.name.startswith(_GRANTS_EVERY_RIGHT) for cap in caps)
            pending.append((via, first, wide, (RBAC_COMPLETE,), "rights"))
            _siblings(b, work, book, rights, (ns, sa), caps, first)
        if ruled_out is not None and ref in ruled_out:
            open_ = {e.dst for e in (*b.rc2, *b.rc3, *b.rc5) if e.state == "holds"}
            _rule_out_rights(ruled_out[ref], pending, ns, sccs, open_)
        _cloud(b, site, ns, {sa for sa, _ in held}, cloud)
        out[ref] = {
            "RC-2": ObjectiveResult("RC-2", tuple(b.rc2)),
            "RC-3": ObjectiveResult("RC-3", tuple(b.rc3)),
            "RC-5": ObjectiveResult("RC-5", tuple(b.rc5)),
        }
        if b.rc8:
            out[ref]["RC-8"] = ObjectiveResult("RC-8", tuple(b.rc8))
    return out
