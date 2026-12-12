"""The containment profile: the assumptions a team accepts, written down where a reviewer can see them (G474).

    apiVersion: kube-noob.dev/v1alpha1
    kind: ContainmentProfile
    metadata: {name: payments}          # optional, free text
    spec:
      acceptedAssumptions:              # each closes the edges that rest on it; nothing else does
        - rbac-input-complete
        - mounted-secrets-hold-no-api-credentials
        - admission-sets-restricted-defaults
        - cni-enforces-networkpolicy
        - workload-input-complete
      boundary:                         # optional: destinations that count as inside, by the name the report prints
        - Deployment/payments/ledger
        - cidr 10.20.0.0/16
      cni: calico                       # optional: the CNI the NetworkPolicy evaluator reads tiers for

Every key is checked. An unknown key, an unknown assumption, or a value of the wrong shape refuses the whole
profile (exit 4): a misspelt `acceptedAssumption` that silently accepted nothing would be read by the person who
wrote it as accepting something, and a profile that silently accepted a misspelt name could not be audited.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kube_noob.containment.admission import MUTATION_PRESERVES
from kube_noob.containment.identity import RBAC_COMPLETE, SECRETS_HOLD_NO_CREDENTIALS, WEBSOCKET_CREATE
from kube_noob.containment.inpod import ADMISSION_DEFAULTS, DEVICES
from kube_noob.containment.network import CNI_ENFORCES, DNS_NOT_RELAY
from kube_noob.containment.peers import BOUNDARY, WORKLOADS_COMPLETE
from kube_noob.errors import BudgetExceeded, KubeNoobError

API_VERSION = "kube-noob.dev/v1alpha1"
KIND = "ContainmentProfile"

#: Every assumption an edge can rest on today, and what accepting it claims.
KNOWN_ASSUMPTIONS: dict[str, str] = {
    RBAC_COMPLETE: "the Roles and bindings in the input are all the cluster has",
    SECRETS_HOLD_NO_CREDENTIALS: "no Secret a pod reads holds a Kubernetes API or cloud credential",
    ADMISSION_DEFAULTS: "admission sets every Pod Security restricted field a manifest leaves unset",
    CNI_ENFORCES: "the cluster's CNI enforces the NetworkPolicy tiers the evaluator read",
    MUTATION_PRESERVES: "no admission object in the cluster weakens a pod it changes or opens a policy it generates",
    WORKLOADS_COMPLETE: "the workloads and volumes in the input are all the cluster has",
    DNS_NOT_RELAY: "the cluster resolver carries nothing out: it answers cluster names or forwards to a filter",
    WEBSOCKET_CREATE: (
        "the API server is Kubernetes 1.35 or later with AuthorizePodWebsocketUpgradeCreatePermission on, "
        "so get on pods/exec without create opens nothing"
    ),
    DEVICES: "a device a pod asks for (a GPU, an SR-IOV function) gives it no way to the node",
}
_TOP = frozenset({"apiVersion", "kind", "metadata", "spec"})
_SPEC = frozenset({"acceptedAssumptions", "boundary", "cni"})
_META = frozenset({"name", "labels", "annotations"})


class ProfileError(KubeNoobError):
    """A containment profile that cannot be read as written: refused, never half-applied (exit 4)."""


@dataclass(frozen=True)
class Profile:
    accepted: frozenset[str] = frozenset()
    cni: str | None = None
    name: str = ""
    boundary: tuple[str, ...] = ()

    @property
    def closes(self) -> frozenset[str]:
        """Every assumption this profile accepts: the named ones, and each destination declared inside."""
        return self.accepted | {f"{BOUNDARY}{entry}" for entry in self.boundary}


def parse(body: Any) -> Profile:
    """A Profile from a loaded document, or ProfileError naming the first thing wrong with it."""
    if not isinstance(body, dict):
        raise ProfileError("a containment profile is a mapping with apiVersion, kind and spec")
    unknown = sorted(set(map(str, body)) - _TOP)
    if unknown:
        raise ProfileError(f"containment profile: unknown key(s) {', '.join(unknown)}")
    if body.get("apiVersion") != API_VERSION:
        raise ProfileError(f"containment profile: apiVersion must be {API_VERSION}, not {body.get('apiVersion')!r}")
    if body.get("kind") != KIND:
        raise ProfileError(f"containment profile: kind must be {KIND}, not {body.get('kind')!r}")
    meta = body.get("metadata", {})
    if not isinstance(meta, dict):
        raise ProfileError("containment profile: metadata must be a mapping")
    unknown = sorted(set(map(str, meta)) - _META)
    if unknown:
        raise ProfileError(f"containment profile: unknown metadata key(s) {', '.join(unknown)}")
    name = meta.get("name", "")
    if not isinstance(name, str):
        raise ProfileError("containment profile: metadata.name must be text")
    spec = body.get("spec")
    if not isinstance(spec, dict):
        raise ProfileError("containment profile: spec must be a mapping")
    unknown = sorted(set(map(str, spec)) - _SPEC)
    if unknown:
        raise ProfileError(f"containment profile: unknown spec key(s) {', '.join(unknown)}")
    accepted = spec.get("acceptedAssumptions", [])
    if not isinstance(accepted, list) or not all(isinstance(a, str) for a in accepted):
        raise ProfileError("containment profile: spec.acceptedAssumptions must be a list of assumption names")
    bad = sorted(set(accepted) - set(KNOWN_ASSUMPTIONS))
    if bad:
        known = ", ".join(sorted(KNOWN_ASSUMPTIONS))
        raise ProfileError(f"containment profile: unknown assumption(s) {', '.join(bad)}; known: {known}")
    boundary = spec.get("boundary", [])
    if not isinstance(boundary, list) or not all(isinstance(b, str) and b.strip() for b in boundary):
        raise ProfileError(
            "containment profile: spec.boundary must be a list of destinations, as the report names them"
        )
    cni = spec.get("cni")
    if cni is not None and (not isinstance(cni, str) or not cni.strip()):
        raise ProfileError("containment profile: spec.cni must be the CNI's name")
    if isinstance(cni, str):
        from kube_noob.debug.cni import parse_cni

        try:
            parse_cni(cni)
        except ValueError as exc:
            raise ProfileError(f"containment profile: spec.cni: {exc}") from exc
    return Profile(
        frozenset(accepted),
        cni.strip().lower() if isinstance(cni, str) else None,
        name,
        tuple(sorted({b.strip().removeprefix(BOUNDARY) for b in boundary})),
    )


def load(text: str) -> Profile:
    """A Profile from the text of a profile file (one YAML or JSON document)."""
    from kube_noob.yamlio import load_documents

    try:
        docs = load_documents(text)
    except BudgetExceeded:
        # A budget run out is the run's own refusal, never this file's (G524, rt30 M2).
        raise
    except Exception as exc:
        raise ProfileError(f"containment profile: not readable as YAML or JSON ({exc})") from exc
    if len(docs) != 1:
        raise ProfileError(f"containment profile: expected one document, found {len(docs)}")
    if docs[0].duplicate_keys:
        # YAML keeps the last of two equal keys; a reviewer reading the first would see a different profile.
        raise ProfileError("containment profile: a key is given twice")
    return parse(docs[0].data)
