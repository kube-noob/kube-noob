"""RC-5, the admission half: what may rewrite a pod after kube-noob read it (G475).

A manifest is what was submitted, not what runs. A mutating webhook, a MutatingAdmissionPolicy, a Kyverno policy with
a `mutate` rule or a Gatekeeper mutation may change the pod between the two -- add a sidecar, flip a field, mount a
volume -- and nothing in the files says what it does. Each one that can apply to a workload (cluster-wide, or in the
workload's namespace) is an edge closed only under ``admission-mutation-preserves-containment``: a team that has read
its mutators and knows none weakens a pod accepts it in the profile; anyone else gets undetermined.

The kinds are read from the raw documents, because the attack-path inventory keeps only the kinds it models.
"""

from __future__ import annotations

from typing import Any

from kube_noob.attack_paths import Inventory, _get, _ns, _sites
from kube_noob.containment.model import Edge, ObjectiveResult, Source

MUTATION_PRESERVES = "admission-mutation-preserves-containment"
"""The assumption that no mutating admission object in the cluster changes a pod in a way that weakens containment."""

BASIS = "admission objects in the input, as read by kube_noob.containment.admission"
_GATEKEEPER_MUTATIONS = "mutations.gatekeeper.sh"


def _mutators(docs: list[dict[str, Any]]) -> list[tuple[str, str | None]]:
    """(Kind/name, namespace it is limited to or None for cluster-wide) for each object that may mutate a pod."""
    out: list[tuple[str, str | None]] = []
    for d in docs:
        kind, group = d.get("kind"), str(d.get("apiVersion") or "").partition("/")[0]
        name = str(_get(d, "metadata", "name") or "?")
        if kind == "MutatingWebhookConfiguration":
            hooks = d.get("webhooks")
            if hooks is None or (isinstance(hooks, list) and not hooks):
                continue  # an object that names no webhook calls none
            out.append((f"{kind}/{name}", None))
        elif kind in {"MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"}:
            out.append((f"{kind}/{name}", None))
        elif group == "kyverno.io" and kind in {"ClusterPolicy", "Policy"}:
            rules = _get(d, "spec", "rules")
            if not isinstance(rules, list) or any(not isinstance(r, dict) or "mutate" in r for r in rules):
                ns = _get(d, "metadata", "namespace") if kind == "Policy" else None
                out.append((f"{kind}/{name}", str(ns) if ns else None))
        elif group == _GATEKEEPER_MUTATIONS:
            out.append((f"{kind}/{name}", None))
    return out


def objectives(docs: list[Any], *, input_digest: str) -> dict[str, dict[str, ObjectiveResult]]:
    """RC-5 admission edges for every pod spec, keyed like the other readers; a pod spec no mutator can reach gets
    none (its RC-5 is decided by the identity reader)."""
    data = [d for d in docs if isinstance(d, dict)]
    mutators = _mutators(data)
    out: dict[str, dict[str, ObjectiveResult]] = {}
    for site in _sites(Inventory.from_documents(data), owned=True):
        ref = site.ref
        n = 2
        while ref in out:
            ref, n = f"{site.ref}#{n}", n + 1
        ns = _ns(site.obj)
        edges = tuple(
            Edge(
                f"workload:{ref}",
                f"admission:{who} may change the pod after this review",
                "admitted-by",
                "absent",
                Source("manifest", input_digest, who),
                BASIS,
                (MUTATION_PRESERVES,),
            )
            for who, limit in mutators
            if limit is None or limit == ns
        )
        out[ref] = {"RC-5": ObjectiveResult("RC-5", edges)} if edges else {}
    return out
