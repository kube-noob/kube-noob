"""One declaration of what a rule's verdict rests on besides its subject, and one check of it (G369).

Its own module, not part of `rules.py`, for the same reason `cprules.py`, `argv.py` and `cpflags.py` are: the
generated plugin copy of a module may not exceed 256 KiB (`scripts/sync_plugin_server.py`, the plugin
directory's own limit), and `rules.py` was 3.5 KiB under it. Nothing here is new behaviour on its own; it is the
`_PARTNER_KINDS` block moved whole and joined with `context=`.

`rules.py` imports this module at the END of its own body and calls `check_evidence` from `run_rules`. The
import is circular by construction -- the check needs `AuditContext`, `RULES` and `object_unreadable`, which
live there -- and it resolves because `rules.py` is fully built by the time that last line runs. So nothing else
should import this module expecting it to bring the rules: import `kube_noob.audit.rules`.

**The defect this joins.** A rule that reads an object it does not judge declared that dependency TWICE:

- `context=` on eight rules, which drives the "evaluated without X" record (`absent_subjects` ->
  `rulesEvaluatedWithout`), checked by G368 against a refused apiVersion group and nothing else;
- `_PARTNER_KINDS` on ten rules, which drives `partner_unreadable`, checked against `object_unreadable` -- a
  field of the wrong type -- and never against a refusal.

They overlapped in exactly one rule, KN-C008, so which half of one question a rule got asked depended on which
list it happened to be in. Measured on one Deployment in `prod` with three replicas, one readable `policy/v1`
PodDisruptionBudget that permits a disruption and one refused `policy.k8s.io/v1` PodDisruptionBudget whose
`minAvailable: 3` on three replicas is the exact thing KN-C009 exists to catch: KN-C009 was in neither
`rulesNotEvaluated` nor `partlyEvaluatedRules` and produced no finding, which is how the control summary counts a
rule checked-and-clean -- over a bundle whose own `notAudited` block names a PodDisruptionBudget nothing read.
Class 9, two sources of truth for one question, with neither of them whole.

`evidence_kinds` is the one declaration and `AuditContext.cannot_judge_absence` the one check. Both predicates
run there, and each document is explained by the predicate that caught it: `refused_summary` for a refused
apiVersion group, and `partner_unreadable`'s channel -- whose published prose is "a field in the input has the
wrong type for what the rule reads ... Fix the field (the schema findings name it)" -- for a field of the wrong
type, which is what that sentence is about. Letting a refused group borrow it would print a true verdict under a
false explanation, which is the G368 defect one layer down.
"""

from __future__ import annotations

from kube_noob import shape
from kube_noob.audit import detection
from kube_noob.audit.podspec import EMBEDDED_POD_SPEC_PATHS, POD_SPEC_PATHS, REPLICATED_KINDS, containers, replicas
from kube_noob.audit.rules import (
    ANY_OBJECT,
    RULES,
    WORKLOAD_SUBJECT,
    AuditContext,
    Rule,
    object_unreadable,
    refusal,
    refused_summary,
)
from kube_noob.catalog import KNOWN_API_GROUPS, REMOVED_APIS, api_group
from kube_noob.yamlio import Document

# Why KN-V011 and KN-V012 reached no verdict about a Service they were GIVEN (G404). Both rules walked past three
# kinds of Service with a bare `continue` -- one with no selector (ExternalName, hand-made Endpoints), one whose
# namespace holds no pod template in the input, one that selects none of the templates there -- and a rule that
# skips its subject records nothing, so the report counted it evaluated and clean and the mechanism walk printed
# "the Service selects at least one pod in this bundle" about a Service that selects nothing by construction.
# Each is legitimate and none is a finding; what was wrong is that the skip was indistinguishable from a verdict.
# Recorded through `nothing_to_judge`, so the score stands (nothing went unread) and the rule is `notEvaluated`
# with these words. Fixed phrases, never the input's own text (class 7). Here and not in `rules.py` only because
# that module is 2 KiB under the plugin directory's per-file limit.
NO_SELECTOR = (
    "a Service here has no selector (ExternalName, or Endpoints made by hand), so which pods it sends to is not "
    "in these manifests"
)
NO_PODS_IN_NAMESPACE = (
    "a Service's namespace holds no pod template in this input, so whether its selector finds a pod was not judged"
)
NO_PODS_SELECTED = (
    "a Service here selects no pod template in this input, so there are no containers to read its targetPort against"
)

# What a rule says when its kind is here and nothing of that kind is what the rule judges (G456). A rule counted as
# evaluated and clean whenever an object of its declared kind was in the input, so KN-N010, which judges one
# controller's ConfigMap, made every ConfigMap evidence for SI-2 and the OSCAL document said `satisfied`.
#
# Two sorts, and the wording is what tells them apart (`oscal._is_absent_subject`). "no ... in the input" is scope:
# the object is outside the rule's question, and a control its other rules DID judge keeps its answer. Any other
# wording is a gap: the object is what the rule reads, and what the rule needs is not stated or not readable there.
NO_NGINX_CONFIGMAP = "no ingress-nginx controller ConfigMap in the input"
NO_NGINX_INGRESS = "no Ingress that ingress-nginx serves in the input"
NO_OWN_BINDING = "no RoleBinding or ClusterRoleBinding besides the cluster's own defaults in the input"
NO_OWN_LEVEL = "no Namespace whose Pod Security level is set by its manifest in the input"
NO_INGRESS_POLICY = "no NetworkPolicy that governs ingress in the input"
NO_POD_BESIDE_POLICY = "no pod spec in the namespace of a NetworkPolicy in the input"
NO_EFS_CLASS = "no EFS StorageClass in the input"
NO_JUDGED_VOLUME = "no PersistentVolume that is local or of a CSI driver with a published path traversal in the input"
NO_TRACKED_API = "no object of an API group whose removals are tracked in the input"
NO_CONTAINER = "no container in the input"
KEPT_FOR_S027 = "a Secret here holds a ServiceAccount token, which KN-S027 reports and this rule does not judge"
NGINX_RELEASE_UNSTATED = "an ingress-nginx image here states no release in its tag, so its advisories are not known"
BINARY_DATA = "a ConfigMap here has binaryData, which is not decoded, so what it holds was not read"
UNKNOWN_PROVISIONER = "a StorageClass here names a provisioner whose volumes are not known to be zonal or not"
AGGREGATED_ROLE = "a ClusterRole here is aggregated, so its grants come from the roles its selectors match"
AUDIT_UNREADABLE = "spec.audit holds a value openshift/api does not define, so what the API server records is not known"


#: The reasons above that put a rule's question outside this input. A reader that asks "did anything read this?"
#: (the mechanism walk) may pass over these when another rule did; a program compares the phrase, never parses it.
OUTSIDE_THE_QUESTION = frozenset(
    {
        NO_NGINX_CONFIGMAP,
        NO_NGINX_INGRESS,
        NO_OWN_BINDING,
        NO_OWN_LEVEL,
        NO_INGRESS_POLICY,
        NO_POD_BESIDE_POLICY,
        NO_EFS_CLASS,
        NO_JUDGED_VOLUME,
        NO_TRACKED_API,
    }
)

_TRACKED_GROUPS = KNOWN_API_GROUPS | {api_group(x.group_version) for x in REMOVED_APIS}


def api_removals_tracked(d: Document) -> bool:
    """Whether KN-V005 and KN-V006 know this object's API. A bundle of somebody's custom resources alone is in no
    table of removals, so it is not shown to be supported (SA-22)."""
    return api_group(d.api_version) in _TRACKED_GROUPS


def grants_aggregated(d: Document) -> bool:
    """Whether the grants of this role are somewhere else: an aggregated ClusterRole's `rules` are overwritten by
    the control plane. A `rules` that is not a list raises, and the rule is then not evaluated (G276)."""
    shape.sequence(d.data.get("rules"), "rules")
    return d.kind == "ClusterRole" and bool(d.data.get("aggregationRule"))


def audit_stated(audit: object) -> bool:
    """Whether an APIServer's `spec.audit` is one KN-S035 can read: absent, or every profile in it is defined."""
    if audit is None:
        return True
    if not isinstance(audit, dict):
        return False
    custom = audit.get("customRules")
    entries = [] if custom is None else custom
    if not isinstance(entries, list) or not all(isinstance(x, dict) for x in entries):
        return False
    stated = [p for p in (audit.get("profile"), *(x.get("profile") for x in entries)) if p not in (None, "")]
    return all(isinstance(p, str) and p in detection.PROFILES for p in stated)


#: The rules whose declared subject is a workload kind rather than "pod spec" and that read only its containers.
_CONTAINER_RULES = frozenset({"KN-C001", "KN-C002", "KN-C003"})


def needs_a_container(ctx: AuditContext, r: Rule) -> None:
    """A pod spec with no container (`spec: {}`, `containers: []`) runs nothing, so a pod rule that found nothing
    there judged nothing. Asked only when the rule found nothing, so no finding is affected."""
    if (WORKLOAD_SUBJECT,) not in r.subjects and r.rule_id not in _CONTAINER_RULES:
        return
    if not any(True for _, pt in ctx.workloads() for _c in containers(pt)):
        ctx.nothing_to_judge(r.rule_id, NO_CONTAINER)


UNKNOWN_REPLICAS = "spec.replicas is not an integer, so how many replicas this workload declares is not known"


def replicas_unknown(d: Document) -> bool:
    """Whether ``d`` is a replicated workload whose replica count cannot be read (G407).

    `podspec.replicas` answers `None` for a count that is not an integer -- `replicas: "1"`, a Helm expression
    left in a quoted string -- and the four rules that read it each turned that `None` into an answer:
    KN-C007 into "not below two" (`reps is not None and reps < 2`), KN-C008, KN-C009 and KN-C010 into "one"
    (`replicas(d) or 1`). So one unreadable field read as "two or more replicas" to the first rule and as "a
    single replica, nothing to spread" to the third, and both said nothing: the node-dark walk printed "every
    Deployment, StatefulSet and ReplicaSet here declares two or more replicas" over `replicas: "1"`, exit 0.

    An unknown count is neither. Each of those rules asks this first and declines on THIS object, naming it,
    through `cannot_decide` with `UNKNOWN_REPLICAS`: the object is here and the rule could not read what it
    needs from it, which is G272's definition of a decline that withholds the score -- unlike a Service with no
    selector (G404), where nothing went unread. A boolean is refused with the strings: Python counts `True` as
    the integer 1 and the API server does not.

    A predicate and not a recorder: the rule records its own decline, because the test that reads which kinds
    a rule asks for (`tests/test_absent_kinds.py`) does not follow a call that hands `ctx` to another module.
    """
    return d.kind in REPLICATED_KINDS and type(replicas(d)) is not int


def ports_shown(ports: object) -> str:
    """The ports a NetworkPolicy rule names, for KN-N007's message (G432): the first five, then a count.

    Only shown, never judged: an entry of any shape is printed as something, so a port the message cannot read
    does not turn the finding off. An entry with no `port` is every port of its protocol. A named port is the
    input's own text, so each is cut to one short line here. In this module only because `rules.py` is about
    1 KiB under the plugin directory's per-file limit.
    """
    items = ports if isinstance(ports, list) else [ports]
    shown = [
        " ".join(str(p.get("port", "any")).split())[:20] if isinstance(p, dict) else "unreadable" for p in items[:5]
    ]
    return ", ".join(shown) + (f" and {len(items) - 5} more" if len(items) > 5 else "")


_WORKLOAD_KINDS = frozenset(POD_SPEC_PATHS) | frozenset(EMBEDDED_POD_SPEC_PATHS)
# The kinds a rule reads as evidence BESIDE the ones its `context=` declares -- the PDB that selects a workload,
# the HPA that scales it. With `context=`, read through `evidence_kinds`, this is ONE declaration of one question,
# checked in ONE place (`cannot_judge_absence`) against BOTH unreadability predicates (G369). It was two:
# `context=` on eight rules asked only about a refused apiVersion and `_PARTNER_KINDS` on ten only about
# `object_unreadable`, they overlapped in one rule, and which half of the question a rule got asked depended on
# which list it was in -- class 9, with neither list whole. Nothing here repeats a kind a rule declares itself.
_EVIDENCE_KINDS: dict[str, frozenset[str]] = {
    "KN-C009": frozenset({"PodDisruptionBudget"}),
    "KN-C012": frozenset({"HorizontalPodAutoscaler"}),
    "KN-C014": frozenset({"HorizontalPodAutoscaler"}),
    "KN-V025": frozenset({"HorizontalPodAutoscaler"}),
    "KN-C013": frozenset({"Secret", "ServiceAccount"}),
    "KN-V011": frozenset({"Service"}),
    "KN-V012": frozenset({"Service"}),
    "KN-V023": frozenset({"Service"}),
    "KN-N012": frozenset({"NetworkPolicy"}),
    "KN-ST002": frozenset({"PersistentVolumeClaim"}),
}
# The rules whose verdict also rests on reading the WORKLOAD they judge: a field of the wrong type in the pod
# template is what a PDB selects and what an HPA targets, so the rule cannot tell "no match" from "a match I
# could not read" (G276). Their own subject, not their evidence -- refusal of a subject is the subject gate's
# answer -- so only the malformed-shape predicate is asked here. KN-C008 declares its PDB in `context=`.
_READS_THE_WORKLOAD_IT_JUDGES: frozenset[str] = frozenset(_EVIDENCE_KINDS) | {"KN-C008"}


def evidence_kinds(rule_id: str) -> frozenset[str]:
    """Every kind ``rule_id`` reads as evidence without judging it: its `context=` and `_EVIDENCE_KINDS`, joined.

    The ONE answer to "what does this rule's verdict rest on besides its subject" (G369). `ANY_OBJECT` and the
    pod-spec subject stand for sets of kinds rather than one, so no refusal of one document explains an absence
    of either and neither is evidence here.
    """
    rule = RULES.get(rule_id)
    declared = frozenset(rule.context) if rule is not None else frozenset()
    return (declared | _EVIDENCE_KINDS.get(rule_id, frozenset())) - {ANY_OBJECT, WORKLOAD_SUBJECT}


def check_evidence(ctx: AuditContext, rule_id: str) -> None:
    """Both unreadability predicates against the ONE declaration of this rule's evidence (G369).

    `cannot_judge_absence` is the check the `context=` loop in `run_rules` calls too, and it is idempotent, so
    a kind declared either way is asked the same question and no object is recorded twice.
    """
    ctx.cannot_judge_absence(rule_id, *evidence_kinds(rule_id))
    if rule_id in _READS_THE_WORKLOAD_IT_JUDGES:
        for d in ctx.docs:
            known = isinstance(d.data, dict) and isinstance(d.data.get("kind"), str)
            if (not known or d.kind in _WORKLOAD_KINDS) and object_unreadable(d.data):
                meta_ok = isinstance(d.data, dict) and object_unreadable({**d.data, "spec": None}) is None
                ctx.partner_unreadable(rule_id, d.ref() if meta_ok else f"document {d.index + 1}")
    refs = ctx.unreadable_partners.get(rule_id)
    if refs:
        names = sorted(refs)
        more = f" and {len(names) - 10} more" if len(names) > 10 else ""
        note = f"an object it depends on could not be read: {', '.join(names[:10])}{more}"
        prior = ctx.unreadable_shapes.get(rule_id)
        ctx.unreadable_shapes[rule_id] = f"{prior}; {note}" if prior else note


def unreadable_evidence(
    ctx: AuditContext, *kinds: str, namespace: str | None = None, name: str | None = None
) -> list[Document]:
    """The objects of these kinds the input HOLDS and nothing read, optionally narrowed to one namespace.

    A rule that reasons from the absence of a kind asks `by_kind` or `has_subject`, and both are
    group-matched (G231, G365): a `projectcalico.org/v3 NetworkPolicy` is correctly not a Kubernetes
    NetworkPolicy, and is therefore indistinguishable there from no NetworkPolicy at all. It is not the
    same thing -- the bundle holds one and the audit refused it, and the report names it under
    `notAudited` -- so the two answers are separated here (G368).

    Matched on the kind NAME, not through a group, because the group is exactly what is wrong. Both
    unreadability predicates count: `refusal` for an apiVersion the rules do not know the kind under, and
    `object_unreadable` for a document whose identity or spec cannot be read at all.

    ``name`` narrows it to the object a finding names, that finding's own granularity (G369). Identity is
    the line: a refused object's name is a fact (`notAudited` prints it) where its spec is not, and an
    unreadable identity matches every name, because the rule cannot then tell it apart.
    """
    out: list[Document] = []
    for d in ctx.docs:
        if not isinstance(d.data, dict) or not isinstance(d.data.get("kind"), str):
            continue
        if d.kind not in kinds:
            continue
        if refusal(d) is None and object_unreadable(d.data) is None:
            continue
        if namespace is not None and ctx.ns(d) != namespace:
            continue
        if name is not None and d.name and d.name != name:
            continue
        out.append(d)
    return out


def cannot_judge_absence(
    ctx: AuditContext,
    rule_id: str,
    *kinds: str,
    namespace: str | None = None,
    name: str | None = None,
    suppresses_finding: bool = False,
) -> bool:
    """Whether ``rule_id`` may state that no object of ``kinds`` is here; records the refusal when it may not.

    True means the input holds such an object and nothing read it, so an absence is not a fact the rule
    has: the rule is undecided, the object is named, and the score is withheld. A namespace narrows it,
    because a refusal in one namespace must not blind the rule in another (G366: the guard has to be at
    the granularity of the thing it guards).

    Through `cannot_decide` with `refused_summary`, NOT through `partner_unreadable`: that path composes
    its reason into `unreadable_shapes`, whose published prose is "a field in the input has the wrong type
    for what the rule reads ... Fix the field (the schema findings name it)". A refused apiVersion group is
    not a field of the wrong type and the fix is not a field, so borrowing that channel would have printed
    a true verdict under a false explanation -- the defect this method exists to remove, one layer down.
    `refused_summary` is the phrase a refused SUBJECT already produces ("1 NetworkPolicy not audited
    (apiVersion names a group ...)"), built from the rule's kinds and the fixed refusal reasons and never
    from the input's own text (class 7).

    A MALFORMED object takes the other channel, and this is the ONE place that chooses (G369): the reason
    follows the DOCUMENT, not the declaration it came from, so each is explained by the predicate that
    caught it and neither borrows the other's words.

    ``suppresses_finding`` is True where a RULE calls this instead of yielding, False where the engine only
    records the gap. It decides whether an acceptance may restore the score (G379).
    """
    blind = ctx.unreadable_evidence(*kinds, namespace=namespace, name=name)
    if blind and suppresses_finding:
        ctx.finding_suppressed.add(rule_id)
    for d in blind:
        if refusal(d) is not None:
            ctx.cannot_decide(rule_id, refused_summary([d]), d.ref())
        else:
            # By position when its own metadata cannot be read, as `check_evidence` does: the same ref,
            # so the two callers cannot record one object twice under two names.
            meta_ok = isinstance(d.data, dict) and object_unreadable({**d.data, "spec": None}) is None
            ctx.partner_unreadable(rule_id, d.ref() if meta_ok else f"document {d.index + 1}")
    return bool(blind)
