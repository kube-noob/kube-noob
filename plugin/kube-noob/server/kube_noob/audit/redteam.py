"""Step 7 - Red Team: hostile-auditor scenarios evaluated against the whole bundle.

Each scenario answers one adversarial question ("what happens if a worker node dies mid-operation?") with a verdict,
the evidence (finding ids / objects), blast radius, safeguards and the commands that verify the safeguard in a cluster.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from kube_noob import shape
from kube_noob.audit.model import Finding, RedTeamScenario, Severity
from kube_noob.audit.podspec import REPLICATED_KINDS, replicas
from kube_noob.audit.rules import WORKLOAD_SUBJECT, AuditContext
from kube_noob.yamlio import get_path

ScenarioFn = Callable[[AuditContext, list[Finding]], RedTeamScenario | None]


# The rule ids the running scenario has read through `_ids`, so `red_team` can tell which of them were not evaluated.
# A context variable, not a module list: the MCP and REST servers run tools in threads, and one shared list let a clean
# run clear what a bad one had recorded, which turned an undecided scenario back into `mitigated` (G276).
_READ: ContextVar[list[str] | None] = ContextVar("kube_noob_redteam_read", default=None)


@contextmanager
def _recording() -> Iterator[list[str]]:
    read: list[str] = []
    token = _READ.set(read)
    try:
        yield read
    finally:
        _READ.reset(token)


def _list(value: object) -> list[Any]:
    """A list as it is, anything else as nothing: a wrong-typed field is the schema stage's finding, not a crash."""
    return value if isinstance(value, list) else []


def _ids(findings: list[Finding], *rule_ids: str) -> list[Finding]:
    read = _READ.get()
    if read is not None:
        read.extend(rule_ids)
    return [f for f in findings if f.rule_id in rule_ids]


def _evidence(fs: list[Finding], limit: int = 8) -> list[str]:
    out = [f"{f.rule_id} {f.resource}{(' ' + f.path) if f.path else ''}: {f.message}" for f in fs[:limit]]
    if len(fs) > limit:
        out.append(f"... and {len(fs) - limit} more")
    return out


def _verdict(fs: list[Finding]) -> tuple[str, Severity]:
    if not fs:
        return "mitigated", Severity.INFO
    return "exposed", max(f.severity for f in fs)


def _no_pod_spec(ctx: AuditContext) -> bool:
    """Whether the input holds no pod spec at all, which is when a scenario about pods does not apply.

    "None the rules could read" is a different statement, and the scenarios used to make that one: a privileged
    Deployment under `apps.k8s.io/v1` has no readable workload, so three scenarios that answer `exposed` for the
    same object under `apps/v1` were dropped from the answer without a word (G342). A pod spec the audit refused
    or could not read keeps the scenario in the answer, where `red_team_with` calls it `undecided`.
    """
    pods = (WORKLOAD_SUBJECT,)
    return not (any(True for _ in ctx.workloads()) or ctx.refused_of(pods) or ctx.unreadable_of(pods))


def node_crash(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    if not any(d.kind in REPLICATED_KINDS for d in ctx.docs):
        return None
    fs = _ids(findings, "KN-C007", "KN-C008", "KN-C010", "KN-ST002", "KN-C001")
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-NODE-CRASH",
        "What happens if a worker node crashes mid-operation?",
        verdict,
        sev,
        _evidence(fs),
        "Single-replica or co-located workloads go down until rescheduled (~5 min default eviction for unreachable "
        "nodes); RWO volumes stay attached to the dead node and block replacement pods (Multi-Attach) until the "
        "attachment times out.",
        [
            "replicas >= 2 (3 for production) with topologySpreadConstraints across zones and hostnames",
            "PodDisruptionBudget maxUnavailable: 1",
            "StatefulSet + volumeClaimTemplates (or RWX storage) instead of a shared RWO claim",
            "readinessProbe so traffic shifts only to healthy replicas",
        ],
        [
            "oc get pods -o wide -l <app-label>   # replicas on distinct nodes/zones",
            "oc adm drain <node> --ignore-daemonsets --delete-emptydir-data --dry-run=server",
            "oc get pdb -n <ns>",
        ],
    )


def zone_outage(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    if not any(d.kind in REPLICATED_KINDS for d in ctx.docs):
        return None
    fs = _ids(findings, "KN-C010", "KN-ST003")
    # Lists only: a claim template list or accessModes of another type crashed this scenario (int, float, bool) until
    # G434's fixture put a StatefulSet with claim templates in front of the wrong-types fuzz. The schema stage owns the
    # finding for that shape (KN-V007); this only declines to add the zonal evidence line on it.
    zonal_sts = [
        d
        for d in ctx.by_kind("StatefulSet")
        if any(
            isinstance(modes := get_path(v, ("spec", "accessModes")), list) and "ReadWriteOnce" in modes
            for v in _list(get_path(d.data, ("spec", "volumeClaimTemplates")))
            if isinstance(v, dict)
        )
    ]
    verdict, sev = _verdict(fs)
    evidence = _evidence(fs)
    if zonal_sts and ctx.platform in {"rosa-classic", "rosa-hcp"}:
        evidence.append(
            f"{', '.join(d.ref() for d in zonal_sts)}: EBS-backed RWO volumes are zonal; pods pinned to a lost AZ "
            "cannot move until the zone returns."
        )
        verdict, sev = "exposed", max(sev, Severity.MEDIUM)
    return RedTeamScenario(
        "RT-ZONE-OUTAGE",
        "What happens if an entire availability zone fails?",
        verdict,
        sev,
        evidence,
        "Replicas concentrated in one zone all fail together; zonal block volumes cannot follow pods to another zone.",
        [
            "topologySpreadConstraints on topology.kubernetes.io/zone with maxSkew: 1",
            "StorageClass volumeBindingMode: WaitForFirstConsumer",
            "application-level replication for stateful services (do not rely on a single zonal volume)",
        ],
        [
            "oc get pods -o custom-columns=NAME:.metadata.name,NODE:.spec.nodeName -l <app-label>",
            "oc get nodes -L topology.kubernetes.io/zone",
        ],
    )


def rwx_split_brain(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    shared: list[str] = []
    pvc_modes: dict[tuple[str, str], list[Any]] = {}
    unread: list[str] = []
    for d in ctx.by_kind("PersistentVolumeClaim"):
        try:
            pvc_modes[(d.namespace or "", d.name)] = shape.sequence(
                get_path(d.data, ("spec", "accessModes")), f"{d.ref()} spec.accessModes"
            )
        except shape.WrongShape as exc:
            unread.append(f"not read: {exc}")
    for d, pt in ctx.workloads():
        if (replicas(d) or 1) < 2:
            continue
        try:
            volumes = shape.sequence(pt.spec.get("volumes"), f"{d.ref()} spec.volumes")
        except shape.WrongShape as exc:
            # Not "no shared volume": the volumes could not be read, so this workload is undecided (G276).
            unread.append(f"not read: {exc}")
            continue
        for v in volumes:
            claim = get_path(v, ("persistentVolumeClaim", "claimName")) if isinstance(v, dict) else None
            if claim and "ReadWriteMany" in pvc_modes.get((d.namespace or "", str(claim)), []):
                shared.append(f"{d.ref()} ({replicas(d)} replicas) writes to RWX claim '{claim}'")
    fs = _ids(findings, "KN-ST001")
    if not shared and not fs and not unread:
        return None
    evidence = shared + _evidence(fs) + unread
    return RedTeamScenario(
        "RT-RWX-SPLIT-BRAIN",
        "Does this ReadWriteMany volume cause split-brain, locking or corruption?",
        "exposed" if shared or fs else "undecided",
        Severity.HIGH if fs else Severity.MEDIUM,
        evidence,
        "RWX only guarantees that several pods can mount the volume. Concurrent writers need application-level "
        "coordination: embedded databases (SQLite, BoltDB, H2, Lucene indexes) on NFS/EFS/CephFS can corrupt or "
        "deadlock; NFS advisory locks are not honoured by every library. Without a valid RWX class the PVC never "
        "binds at all.",
        [
            "confirm the application supports multiple concurrent writers (or elect a single writer via a Lease)",
            "never put embedded databases on shared file storage; use a StatefulSet with per-replica RWO volumes",
            "use a real RWX class (efs-sc on ROSA, ocs-storagecluster-cephfs on ODF)",
        ],
        ["oc get pvc -n <ns> -o wide", "oc describe pvc <claim> -n <ns>   # look for ProvisioningFailed"],
    )


def exposure(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    if not ctx.by_kind("Route", "Ingress", "Service", "Gateway", "HTTPRoute"):
        return None
    fs = _ids(
        findings,
        "KN-N002",
        "KN-N003",
        "KN-N004",
        "KN-N005",
        "KN-N001",
        "KN-N007",
        "KN-N008",
        "KN-N009",
        "KN-N010",
        "KN-N011",
        "KN-N012",
    )
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-EXPOSURE",
        "Is there an exposed route, insecure ingress path or open lateral-movement path?",
        verdict,
        sev,
        _evidence(fs),
        "Plain-HTTP routes leak credentials; public load balancers and NodePorts expose services to the internet; "
        "missing NetworkPolicies let any compromised pod reach this workload.",
        [
            "Route tls.termination edge/reencrypt with insecureEdgeTerminationPolicy: Redirect",
            "default-deny NetworkPolicy + allow from the ingress router namespace only",
            "internal load balancers / loadBalancerSourceRanges",
        ],
        [
            "oc get routes -A -o custom-columns=NAME:.metadata.name,TLS:.spec.tls.termination,"
            "INSECURE:.spec.tls.insecureEdgeTerminationPolicy",
            "oc get networkpolicy -n <ns>",
            "curl -sv http://<route-host>/   # must redirect to https",
        ],
    )


def privilege_escalation(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    fs = _ids(
        findings,
        "KN-S001",
        "KN-S005",
        "KN-S009",
        "KN-S010",
        "KN-S015",
        "KN-S016",
        "KN-S017",
        "KN-S019",
        "KN-S020",
        "KN-S021",
        "KN-S022",
        "KN-S023",
        "KN-S025",
        "KN-S028",
        "KN-S042",
        "KN-S043",
        "KN-S044",
        "KN-S045",
        "KN-ST006",
        "KN-S002",
        "KN-S003",
        # The control plane itself: an API server that authorizes everything, and an etcd anyone can reach, are
        # the cluster takeover this scenario is about, one step shorter (G272).
        "KN-S038",
        "KN-S039",
    )
    fs = [f for f in fs if f.severity >= Severity.MEDIUM]
    if not ctx.docs:
        return None
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-PRIVESC",
        "If an attacker gets code execution in this pod, can they escalate to the node or the cluster?",
        verdict,
        sev,
        _evidence(fs),
        "Privileged containers, host namespaces/paths, dangerous capabilities and broad RBAC each turn a single "
        "compromised pod into node or cluster takeover.",
        [
            "Pod Security 'restricted' (restricted-v2 SCC on OpenShift)",
            "automountServiceAccountToken: false; least-privilege Roles without wildcards",
            "RHACS/StackRox deploy-time enforcement of the matching default policies",
        ],
        [
            "oc auth can-i --list --as=system:serviceaccount:<ns>:<sa>",
            "oc get pod <pod> -o jsonpath='{.metadata.annotations.openshift\\.io/scc}'",
        ],
    )


def upgrade_block(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    if not ctx.by_kind("PodDisruptionBudget"):
        return None
    fs = _ids(findings, "KN-C009")
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-UPGRADE-BLOCK",
        "Will this stall a cluster upgrade or node drain?",
        verdict,
        sev,
        _evidence(fs),
        "A PDB that permits zero disruptions makes `drain` wait forever; OpenShift/ROSA upgrades roll nodes one by "
        "one and stop at this node.",
        ["maxUnavailable: 1 with replicas >= 2", "monitor PodDisruptionBudgetAtLimit alerts"],
        [
            "oc get pdb -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,"
            "ALLOWED:.status.disruptionsAllowed"
        ],
    )


def secret_leak(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    read = ("KN-S013", "KN-S018", "KN-S026", "KN-S027", "KN-S014")
    fs = [f for f in _ids(findings, *read) if f.severity >= Severity.LOW]
    if not fs and not any(r in ctx.undecided or r in ctx.unread_subjects for r in read):
        return None  # shown only when something leaks -- or when whether it does could not be decided (G276)
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-SECRET-LEAK",
        "Can secrets leak through manifests, Git history, env dumps or mounted tokens?",
        verdict,
        sev,
        _evidence(fs),
        "Literal credentials end up in Git, CI logs and `oc get -o yaml`; mounted SA tokens give API access to any "
        "attacker with RCE.",
        [
            "secretKeyRef / external secret store",
            "automountServiceAccountToken: false",
            "rotate any credential that was ever committed",
        ],
        [
            "git log -p | grep -iE 'password|token|secret'   # audit history",
            "oc set env deployment/<name> --list -n <ns>",
        ],
    )


def resource_starvation(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    fs = _ids(findings, "KN-C004", "KN-C005", "KN-C006", "KN-C003", "KN-C014")
    if _no_pod_spec(ctx):
        return None
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-RESOURCE-STARVATION",
        "Can a traffic spike or memory leak take down neighbours or trigger restart storms?",
        verdict,
        sev,
        _evidence(fs),
        "Unbounded memory triggers node OOM kills of unrelated pods; BestEffort pods are evicted first; aggressive "
        "liveness probes amplify slowness into restarts; a manifest that sets spec.replicas under an HPA scales the "
        "workload back down on every apply, peak or not.",
        [
            "requests + memory limits on every container",
            "namespace LimitRange and ResourceQuota",
            "liveness checks only the process; failureThreshold >= 3",
            "no spec.replicas on a workload an HPA scales; minReplicas sets the floor",
        ],
        ["oc adm top pods -n <ns>", "oc get events -n <ns> --field-selector reason=OOMKilling"],
    )


def supply_chain(ctx: AuditContext, findings: list[Finding]) -> RedTeamScenario | None:
    fs = [f for f in _ids(findings, "KN-S012") if f.severity >= Severity.MEDIUM]
    if _no_pod_spec(ctx):
        return None
    verdict, sev = _verdict(fs)
    return RedTeamScenario(
        "RT-SUPPLY-CHAIN",
        "Could a different (malicious or broken) image run than the one that was reviewed?",
        verdict,
        sev,
        _evidence(fs),
        "Mutable tags can be re-pushed; rollbacks become non-deterministic and scans/signatures no longer apply to "
        "what runs.",
        [
            "pin images by digest",
            "verify signatures (sigstore/cosign) via admission policy",
            "RHACS 'Latest tag' and image-signature policies in enforce mode",
        ],
        ["oc get pods -n <ns> -o jsonpath='{range .items[*]}{.status.containerStatuses[*].imageID}{\"\\n\"}{end}'"],
    )


SCENARIOS: tuple[ScenarioFn, ...] = (
    node_crash,
    zone_outage,
    rwx_split_brain,
    exposure,
    privilege_escalation,
    upgrade_block,
    secret_leak,
    resource_starvation,
    supply_chain,
)


def rules_read(fn: ScenarioFn, ctx: AuditContext, findings: list[Finding]) -> list[str]:
    """The rule ids ``fn`` reads, in the order it reads them."""
    with _recording() as read:
        fn(ctx, findings)
    return list(dict.fromkeys(read))


def red_team_with(
    ctx: AuditContext,
    findings: list[Finding],
    scenarios: tuple[ScenarioFn, ...],
    not_audited: list[dict[str, Any]] | None = None,
) -> list[RedTeamScenario]:
    """Run ``scenarios``. A scenario is only as decided as the rules it reads: "mitigated" claims each of them ran
    and found nothing, so when one did not run (it declined to decide, or could not read its input) the verdict is
    `undecided` and the rule is named. An `exposed` scenario stays exposed -- a finding is a finding -- and names the
    rules it could not consult as well (G276).

    A rule that never ran because its subject was in the input and not read is the same case, and was not treated
    as one: `run_rules` records it in `no_subject`, not `undecided`, so a privileged Deployment the audit refused
    for its apiVersion came back `RT-NODE-CRASH: mitigated` on `evidence: []` -- an affirmative claim of safety
    about an object nothing read, beside an `assumptions` line saying so (G342). Only a subject that was PRESENT
    and unread counts (`unread_subjects`). A subject that is absent ("no PersistentVolumeClaim in the input") is
    this input's scope, and counting it would make every scenario on every bundle undecided.

    ``not_audited`` is the report's `notAudited` rows, and the third case of the same thing (G363). Both checks
    above ask whether a RULE ran. A rule runs as soon as one object gives it a subject, and is then clean about
    the objects it read: a hardened Pod beside a privileged Tekton step left `RT-RESOURCE-STARVATION` and
    `RT-SUPPLY-CHAIN` `mitigated` on `evidence: []`, and an InferenceService whose image an operator supplies was
    `RT-SUPPLY-CHAIN: mitigated` about an image that is not in the input. No rule declined and no subject was
    missing, so nothing above fires -- the object is in no rule's record at all. While a row is listed, no scenario
    is `mitigated`: every scenario here is a claim about what the workloads in this input can do, and the row is
    an object, or a container, that claim was made without. `exposed` is untouched: a finding is a finding."""
    rows = [r for r in (not_audited or []) if isinstance(r, dict)]
    unaudited = ""
    if rows:
        # The rows' own cleaned, bounded `object` and fixed-phrase `why` (`engine._not_audited_row`), never the
        # input's text read again here (class 7). Bounded: on a thousand objects this is one line, not a page.
        shown = "; ".join(f"{r.get('object') or '?'} ({r.get('why') or 'no reason recorded'})" for r in rows[:3])
        unaudited = (
            f"{len(rows)} object(s) in this input were not audited, so this scenario cannot be called mitigated: "
            f"{shown}{f'; and {len(rows) - 3} more' if len(rows) > 3 else ''}"
        )
    out: list[RedTeamScenario] = []
    for fn in scenarios:
        with _recording() as recorded:
            s = fn(ctx, findings)
        read = list(dict.fromkeys(recorded))
        if s is None:
            continue
        missing = [r for r in read if r in ctx.undecided]
        named = [f"{r} ({ctx.unreadable_shapes[r]})" if r in ctx.unreadable_shapes else r for r in missing]
        # Grouped by the objects, not one clause per rule: five rules that all wanted the same Deployment are one
        # reason, and the object's name is the part a reader can act on.
        unread: dict[str, list[str]] = {}
        for r in read:
            if r in ctx.unread_subjects and r not in missing:
                unread.setdefault(ctx.unread_subjects[r], []).append(r)
        named += [f"{', '.join(rules)} ({why})" for why, rules in unread.items()]
        if named:
            s.evidence = [
                *s.evidence,
                f"not evaluated, so this scenario cannot be called mitigated: {', '.join(named)}",
            ]
            if s.verdict == "mitigated":
                s.verdict = "undecided"
        if unaudited and s.verdict == "mitigated":
            s.evidence = [*s.evidence, unaudited]
            s.verdict = "undecided"
        out.append(s)
    return out


def red_team(
    ctx: AuditContext, findings: list[Finding], not_audited: list[dict[str, Any]] | None = None
) -> list[RedTeamScenario]:
    return red_team_with(ctx, findings, SCENARIOS, not_audited)
