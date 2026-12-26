"""What happened to a workload while it ran: the API server's audit log, read against a containment verdict (G479).

A verdict is about the objects it read. After that, and with no manifest changing, somebody can open a NetworkPolicy,
bind a role, relax a namespace, put a debugging container into a pod, or run a command in it. The API server's audit log
records all of those, and it is a file the user already has: nothing here needs a sensor, an agent or a cluster.

**The log can only take a verdict away.** An event is evidence. A log that shows nothing is not: an audit policy that
records nothing, a backend that dropped events when its buffer filled, and one API server's file out of three all look
like a cluster where nothing happened. So:

- a successful write to something the verdict rests on, after the input was collected, leaves the objectives that rest
  on it undetermined, and names the write;
- a command run in a pod, or a container added to it, leaves that workload undetermined: what runs there is no longer
  only what was reviewed;
- a request an account was allowed to make under a binding the input does not hold refutes ``rbac-input-complete``,
  whoever accepted it;
- a token the review says no container holds, presented from one of the workload's pods, contradicts the review;
- a log with no event in it, a line that could not be read, and a log that ends before the input was collected each
  leave the whole bundle undetermined: a check that looked at nothing has not passed.

A path the static reading proves open stays open whatever the log says. What no API audit log records -- a connection
between pods, a call made straight to a kubelet, what a process does inside its container -- is not answered here.

Only the request's metadata is read (verb, object, user, time, status, the authorizer's reason), never a body.
Event fields: https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/.
"""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import posixpath
import re
import statistics
from array import array
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, unquote

from kube_noob import limits
from kube_noob.attack_paths import LIVE_RESOURCES, Inventory, _get, _list, _name, _ns, _Site
from kube_noob.containment import enums
from kube_noob.containment.model import Edge, Source
from kube_noob.errors import ConfigError
from kube_noob.sanitize import DuplicateKey, loads_bounded, unique_keys

BASIS = "kubernetes api audit events, as read by kube_noob.containment.runtime"
DRIFT_BASIS = "running pods' status, as read by kube_noob.containment.runtime"
NOTE = "a log that shows nothing is not evidence that nothing happened"

#: How many entries each list of the report carries.
MAX_LISTED = 50
MAX_SOURCES = 100_000
#: G528, rt36. A silence in an audit log is a hole -- a rotated file that was not given, or a pipeline that dropped
#: -- when it is longer than ``GAP_FACTOR`` times the file's own median interval between events and longer than
#: ``GAP_FLOOR`` seconds. It is judged per file, because several API servers each write their own, and one that stopped
#: is hidden by the others in a merged timeline. Audit IDs are random, so the order is read from the timestamps.
GAP_FACTOR = 20
#: No silence shorter than this is called a hole, however dense the log: an API server restarting, or a leader
#: election, is quiet for seconds, and a rule that fires on those fires on every cluster.
GAP_FLOOR = 30
#: G560 (Grok, 19 Dec, C). Seconds by which two clocks may disagree: the collector's (`--collected-at`), the API
#: server's (the audit log) and each node's (Falco, Tetragon, a canary). Times on one clock are compared as written;
#: across two, an order is taken only when it holds with this much doubt in the direction that proves less, and
#: never by rewriting a time. Under one 10 s Lease renewal, so it hides no hole; wider than healthy NTP.
CLOCK_SLACK = 5.0
#: A file whose median interval is above this has no rhythm to judge a silence by: it is sparse, or filtered. Every
#: kubelet renews its node's Lease every 10 seconds and controllers read on shorter loops, so an API server whose
#: policy writes what the verdict relies on (a ServiceAccount's requests, any verb) writes far more often than once
#: in 15 seconds. Above it nothing is proven about holes and none is claimed (rt36 H1: without the ceiling an
#: hourly log with 19 hours missing read "no silence longer than 72000 s").
RHYTHM_CEILING = 15.0
#: The longest a silence can be without being a hole: ``GAP_FACTOR`` times the ceiling. Also what "well before" means
#: for a file with no rhythm that ends, or begins, apart from the others.
GAP_SECONDS = int(GAP_FACTOR * RHYTHM_CEILING)
#: Fewer timestamps than this say nothing about a file's rhythm: a silence in them is not told from a quiet cluster
#: or a filtered export, so it is reported as not proven, never as a hole and never as none.
#: How many DIFFERENT instants a file needs before a rhythm is read from it (rt37 H3: 120 lines at three instants
#: had a median interval of zero and "no hole"). Every node's kubelet renews its Lease every 10 s, so the smallest
#: cluster's log holds 100 different instants in under 17 minutes; a file with fewer is a clip, a fixture or a
#: filtered export, and its silences mean nothing. Counted as instants, never lines: one request is two or three
#: lines at one time (RequestReceived, ResponseStarted, ResponseComplete), and a burst is many.
GAP_MIN_EVENTS = 100
#: G550, Fable FP-5. A kubelet renews its node's Lease every 10 s, and the Lease lasts 40 s: four renewals. A file
#: that carries steady renewals has a clock of its own, and a silence in the whole file longer than four of its
#: renewal intervals is every node's renewal stopping at once, which no node outage does. Without this a quiet
#: cluster, whose log is mostly renewals, had a median of 10 s and let 200 s of deleted events through.
LEASE_FACTOR = 4
#: Renewals of one node's Lease, at different times, before its interval is read: five minutes at 10 s.
LEASE_MIN_RENEWALS = 30
#: G556 (Grok, 19 Dec): who writes a Node when its kubelet stops renewing. A node whose Lease lapses is marked
#: NotReady by the node lifecycle controller, so a gap in one node's renewals with no such write is lines missing,
#: not a node down: deleting every line of a stretch but another node's renewals keeps the file loud.
NODE_CONTROLLERS = frozenset({"system:serviceaccount:kube-system:node-controller", "system:kube-controller-manager"})
#: How a node's own renewal gap names itself among the holes: "<file>, node <name>" and this.
RENEWALS = "'s Lease renewals"
#: Holes named one by one in the reasons; the section lists up to MAX_LISTED.
GAP_REASONS = 3


#: (level, stage, user, groups, verb, namespace, API group, resource, subresource, name) of one request (G552).
Shape = tuple[str, str, str, tuple[str, ...], str, str, str, str, str, str]
#: Kinds of request kept for the policy check: a cluster's objects, not its lines.
MAX_SHAPES = 200_000


def _shape(item: dict[str, Any], event: Event) -> Shape | None:
    """The request as `--audit-policy` matches it, with what the API server wrote for it; None for a request to a
    non-resource URL, which no rule read here decides, or a line without its level or stage."""
    level, stage = _text(item.get("level")), _text(item.get("stage"))
    if not level or not stage or not isinstance(item.get("objectRef"), dict) or not event.resource:
        return None
    user = item.get("user")
    groups = user.get("groups") if isinstance(user, dict) else None
    named = tuple(sorted(g for g in groups if isinstance(g, str))) if isinstance(groups, list) else ()
    return (
        level,
        stage,
        event.authenticated,
        named,
        event.verb,
        event.ns,
        event.group,
        event.resource,
        event.sub,
        event.name,
    )


@dataclass
class Span:
    """One file of the audit log (rt36 H3): when each event in it was written, and how many carry no time."""

    name: str = ""
    #: When every audit event read from the file was written (any stage, kept or not), in seconds.
    times: array[float] = field(default_factory=lambda: array("d"))
    #: Events with no time, or one that is not RFC 3339 with a zone: they are in no window and fill no silence.
    undated: int = 0
    #: Lines of the file that are not blank: none at all is an empty file, which is not a quiet one (rt37 L3).
    lines: int = 0
    #: Node name -> when its own kubelet renewed its Lease, as written once a request completed (G550).
    leases: dict[str, list[float]] = field(default_factory=dict)
    #: Node name -> when the node controller wrote that Node (G556): what a real outage leaves in the log.
    marked: dict[str, list[float]] = field(default_factory=dict)
    _ordered: list[float] | None = field(default=None, repr=False)
    _instants: list[float] | None = field(default=None, repr=False)
    _counted: int = field(default=-1, repr=False)
    _renewal: tuple[int, float | None] = field(default=(-1, None), repr=False)

    @property
    def ordered(self) -> list[float]:
        if self._ordered is None or len(self._ordered) != len(self.times):
            self._ordered = sorted(self.times)
        return self._ordered

    @property
    def window(self) -> tuple[float, float] | None:
        return (self.ordered[0], self.ordered[-1]) if len(self.times) else None

    @property
    def instants(self) -> list[float]:
        """The different times its events carry, in order: what a rhythm is read from (rt37 H3)."""
        if self._instants is None or self._counted != len(self.times):
            self._instants, self._counted = sorted(set(self.times)), len(self.times)
        return self._instants

    @property
    def median(self) -> float | None:
        """The median interval between the different instants of its events; None with fewer than
        ``GAP_MIN_EVENTS`` of them. Never zero: lines that share a time are one instant."""
        found = self.instants
        if len(found) < GAP_MIN_EVENTS:
            return None
        return statistics.median(b - a for a, b in itertools.pairwise(found))

    @property
    def rhythm(self) -> float | None:
        """The median interval, when the file has enough events and is dense enough for one to mean anything."""
        median = self.median
        return median if median is not None and median <= RHYTHM_CEILING else None

    @property
    def renewal(self) -> float | None:
        """The shortest median interval at which a node's kubelet renewed its own Lease in this file, among nodes
        renewing steadily (``LEASE_MIN_RENEWALS`` or more, no slower than ``RHYTHM_CEILING``); None without one."""
        counted = sum(len(t) for t in self.leases.values())
        if self._renewal[0] == counted:
            return self._renewal[1]
        found = []
        for times in self.leases.values():
            instants = sorted(set(times))
            if len(instants) >= LEASE_MIN_RENEWALS:
                median = statistics.median(b - a for a, b in itertools.pairwise(instants))
                if 0 < median <= RHYTHM_CEILING:
                    found.append(median)
        self._renewal = (counted, min(found, default=None))
        return self._renewal[1]

    @property
    def leased(self) -> bool:
        """Whether node Lease renewals, not the file's own median, set its threshold (G550)."""
        renewal, rhythm = self.renewal, self.rhythm
        return renewal is not None and (rhythm is None or LEASE_FACTOR * renewal < GAP_FACTOR * rhythm)

    @property
    def threshold(self) -> float | None:
        """The silence that is a hole in this file, in seconds; None when it has no rhythm. Where nodes renew their
        Leases in it steadily, no more than ``LEASE_FACTOR`` renewal intervals (G550)."""
        if self.leased and self.renewal is not None:
            return max(float(GAP_FLOOR), LEASE_FACTOR * self.renewal)
        rhythm = self.rhythm
        return max(float(GAP_FLOOR), GAP_FACTOR * rhythm) if rhythm is not None else None

    @property
    def longest(self) -> float | None:
        """Its longest silence, whether or not it is a hole."""
        return max((b - a for a, b in itertools.pairwise(self.ordered)), default=None)

    def holes(self, since: float | None) -> list[tuple[float, float]]:
        least = self.threshold
        if least is None:
            return []
        return [(a, b) for a, b in itertools.pairwise(self.ordered) if b - a > least and (since is None or b > since)]

    def node_holes(self, since: float | None) -> list[tuple[str, float, float, float]]:
        """(node, from, to, its renewal interval) for each stretch in which one node's own kubelet, renewing steadily,
        renewed nothing for longer than ``LEASE_FACTOR`` of its intervals, while the file kept other lines, and the
        node controller wrote nothing about that node (G556). A whole-file silence is :meth:`holes`'s; a node really
        down is marked by its controller."""
        whole = self.holes(since)
        out: list[tuple[str, float, float, float]] = []
        for node, times in sorted(self.leases.items()):
            instants = sorted(set(times))
            if len(instants) < LEASE_MIN_RENEWALS:
                continue
            median = statistics.median(b - a for a, b in itertools.pairwise(instants))
            if not 0 < median <= RHYTHM_CEILING:
                continue
            least = max(float(GAP_FLOOR), LEASE_FACTOR * median)
            marks = self.marked.get(node, [])
            for a, b in itertools.pairwise(instants):
                if b - a <= least or (since is not None and b <= since):
                    continue
                if any(a <= m <= b for m in marks):
                    continue
                # What a whole-file silence already names is not named again: only the stretch it leaves counts.
                covered = sum(max(0.0, min(b, wb) - max(a, wa)) for wa, wb in whole)
                if (b - a) - covered <= least:
                    continue
                out.append((node, a, b, median))
        return out


_WRITES = frozenset({"create", "update", "patch", "delete", "deletecollection"})
_NETWORK_GROUPS = frozenset(
    {
        "crd.antrea.io",
        "networking.k8s.io",
        "policy.networking.k8s.io",
        "cilium.io",
        "projectcalico.org",
        "crd.projectcalico.org",
        "k8s.ovn.org",
        "network.openshift.io",
    }
)
_NETWORK_RESOURCES = re.compile(r"(polic|firewall|cidrgroup|egress)")
_ADMISSION_GROUPS = frozenset(
    {
        "admissionregistration.k8s.io",
        "security.openshift.io",
        "policies.kyverno.io",
        "templates.gatekeeper.sh",
        "constraints.gatekeeper.sh",
        "mutations.gatekeeper.sh",
        "config.gatekeeper.sh",
    }
)
#: Groups whose objects give a ServiceAccount a cloud role.
_CLOUD_GROUPS = frozenset({"eks.services.k8s.aws"})
_KYVERNO = frozenset({"policies", "clusterpolicies", "policyexceptions"})
_WORKLOADS: dict[str, str] = {
    "deployments": "Deployment",
    "statefulsets": "StatefulSet",
    "daemonsets": "DaemonSet",
    "replicasets": "ReplicaSet",
    "replicationcontrollers": "ReplicationController",
    "deploymentconfigs": "DeploymentConfig",
    "jobs": "Job",
    "cronjobs": "CronJob",
    "pods": "Pod",
}
#: The cluster's own controllers, by name: they make the pods of a workload that was reviewed, from the template that
#: was. Not every account in kube-system -- anything can be installed there (G479, second red team) -- and not a node,
#: whose kubelet creates a mirror pod from a file no review read.
_CONTROLLERS = frozenset(
    {
        *(
            f"system:serviceaccount:kube-system:{name}"
            for name in (
                "replicaset-controller",
                "deployment-controller",
                "statefulset-controller",
                "daemon-set-controller",
                "job-controller",
                "cronjob-controller",
                "replication-controller",
                "generic-garbage-collector",
                "horizontal-pod-autoscaler",
                "disruption-controller",
            )
        ),
        *(
            f"system:serviceaccount:openshift-infra:{name}"
            for name in ("deploymentconfig-controller", "deployer-controller", "build-controller")
        ),
        "system:kube-controller-manager",
        "system:kube-scheduler",
    }
)
#: The controllers that approve kubelets' own client and serving certificates.
_CSR_APPROVERS = frozenset(
    {
        "system:kube-controller-manager",
        "system:serviceaccount:kube-system:certificate-controller",
        "system:serviceaccount:openshift-cluster-machine-approver:machine-approver-sa",
    }
)
#: The default bindings every cluster has, by which any account may use discovery and review its own rights.
_DEFAULT_BINDINGS = frozenset(
    {
        "system:basic-user",
        "system:discovery",
        "system:public-info-viewer",
        "system:service-account-issuer-discovery",
        "system:oauth-token-deleters",
        "basic-users",
        "self-access-reviewers",
        "cluster-status-binding",
    }
)
#: The kubelet paths that put somebody inside a pod: a command, an attached terminal, or a copy of its memory
#: (`/checkpoint` writes every page of the container's processes to the node's disk). Read from the decoded path.
_KUBELET_ENTRY = re.compile(r"^(run|exec|attach|checkpoint)/([^/]+)/([^/]+)(?:/|$)")
#: The kubelet paths that only report on it (G489). Every other path takes the verdict away for the pods on that node:
#: an allowlist, because the kubelet's API grows and a reader that names only the dangerous paths passes the new ones.
_KUBELET_HARMLESS = frozenset({"healthz", "metrics", "stats", "pods", "runningpods", "spec", "logs", "containerLogs"})
#: The pod `kubectl debug node/<node>` creates: it shares the node's namespaces and mounts its root filesystem.
_NODE_DEBUGGER = re.compile(r"^node-debugger-(.+)-[a-z0-9]{5}\Z")
#: `oc debug node/<node>`: `<node>-debug-<suffix>` in a temporary `openshift-debug-*` namespace (rt5 F4).
_OC_DEBUGGER = re.compile(r"^(.+)-debug-[a-z0-9]{5}\Z")
_BINDING = re.compile(r'^RBAC: allowed by (RoleBinding|ClusterRoleBinding) "([^"]+)"')
_PSA_VIOLATIONS = "pod-security.kubernetes.io/audit-violations"
_PSA_EXEMPT = "pod-security.kubernetes.io/exempt"
_PSA_ERROR = "pod-security.kubernetes.io/error"
_VAP_FAILURE = "validation.policy.admission.k8s.io/validation_failure"
#: An annotation that is there and cannot be read as text says something was written, never nothing (rt12 F5).
UNREADABLE = "(an annotation kube-noob could not read)"
_POD_NAME = "authentication.kubernetes.io/pod-name"
_POD_UID = "authentication.kubernetes.io/pod-uid"


@dataclass(frozen=True)
class Event:
    when: datetime | None
    at: str
    verb: str
    group: str
    resource: str
    sub: str
    ns: str
    name: str
    user: str
    code: int | None
    reason: str
    pod: str
    uri: str = ""
    #: Which request this is: its audit ID (which a client may choose) and when the API server received it (which it
    #: may not). Every stage of one request carries both; a RequestReceived event is matched to its answer by them.
    request: tuple[str, str] = ("", "")
    #: The address the API server saw the connection come from: the last of `sourceIPs`, which lists the
    #: X-Forwarded-For entries (written by the client) first (G487).
    source: str = ""
    #: The credential that was presented: the authenticating user, its pod and that pod's UID. An impersonated request
    #: acts as somebody else, and is still made with this token, from this address (rt4 F2).
    token: tuple[str, str, str] = ("", "", "")
    #: Who authenticated, before any impersonation (rt5 F5).
    authenticated: str = ""
    #: The ServiceAccount whose token was presented when that token names no pod (a legacy Secret token, a
    #: TokenRequest with no bound object): empty for a pod-bound token and for any other credential (G549).
    unbound: str = ""
    #: What admission wrote about the object it let through (G498): Pod Security's audit violation, the dimension it
    #: exempted the request on, and every ValidatingAdmissionPolicy that failed without denying it.
    psa_violation: str = ""
    psa_exempt: str = ""
    vap_failed: tuple[str, ...] = ()
    #: The authorizer's decision (`authorization.k8s.io/decision`): "forbid" on a request RBAC refused (G512).
    decision: str = ""

    @property
    def dry_run(self) -> bool:
        """Asked to be checked and not stored: GitOps controllers do this to every object on every interval."""
        query = self.uri.partition("?")[2]
        return "dryRun=All" in query.split("&")

    @property
    def happened(self) -> bool:
        """The API server did it. A status that is missing is not a refusal."""
        return not (self.code is not None and 400 <= self.code < 500)

    @property
    def refused(self) -> bool:
        """Turned down, so it did not happen. A 5xx, a 0 or no status at all may have been stored before it failed."""
        return not self.happened

    @property
    def what(self) -> str:
        kind = self.resource + (f"/{self.sub}" if self.sub else "")
        where = "/".join(x for x in (self.ns, self.name) if x)
        return f"{kind} {where}".strip()


@dataclass
class Log:
    """The audit events that can bear on a verdict, and what is known about the log itself."""

    events: list[Event] = field(default_factory=list)
    total: int = 0
    unread: int = 0
    first: datetime | None = None
    last: datetime | None = None
    since: datetime | None = None
    digest: str = ""
    #: The addresses requests came from, any request by anybody (at most MAX_SOURCES): whether the log sees where
    #: requests come from at all (G487).
    sources: set[str] = field(default_factory=set)
    #: Source address -> the latest time a request came from it (G557), for the sources kept.
    last_from: dict[str, float] = field(default_factory=dict)
    #: What the audit policy that wrote this log leaves unwritten (G490); None when no policy was given.
    blind: list[str] | None = None
    #: What a managed service's envelopes said about the log as a whole (G501): an admin-only category, a page.
    export_notes: set[str] = field(default_factory=set)
    #: G528, rt36 H3. The log file by file: several rotated files may be given in any order, and several API servers
    #: each write their own.
    spans: list[Span] = field(default_factory=list)
    #: Lines that begin a JSON object and stop before it closes: a file cut off while it was written or copied.
    cut: int = 0
    #: Lines refused because an object in them, or in the event a managed service's envelope carries as a string,
    #: gives one key twice (G542): counted in ``unread`` too.
    duplicated: int = 0
    #: What of the audit policy this reader could not read (an unknown key): None when no policy was given.
    policy_unread: list[str] | None = None
    #: What the policy sets that changes nothing here, said so nobody has to wonder (`omitManagedFields`).
    policy_notes: list[str] = field(default_factory=list)
    #: (source, field, value) -> events carrying a value no table in containment.enums decides (G536).
    unjudged: dict[tuple[str, str, str], int] = field(default_factory=dict)
    #: Each kind of resource request the log holds, as the audit policy matches it (level, stage, user, groups, verb,
    #: namespace, API group, resource, subresource, name) -> how many lines: held against `--audit-policy` (G552).
    shapes: dict[Shape, int] = field(default_factory=dict)
    #: Lines whose kind was not kept once ``MAX_SHAPES`` kinds were.
    shapes_dropped: int = 0

    @property
    def dated(self) -> int:
        return sum(len(sp.times) for sp in self.spans)

    @property
    def undated(self) -> int:
        return sum(sp.undated for sp in self.spans)

    @property
    def window(self) -> tuple[float, float] | None:
        """The first and last time any event in any file was written."""
        found = [w for sp in self.spans if (w := sp.window) is not None]
        return (min(w[0] for w in found), max(w[1] for w in found)) if found else None

    @property
    def _since(self) -> float | None:
        return self.since.timestamp() if self.since is not None else None

    @property
    def holes(self) -> list[tuple[str, float, float, float]]:
        """(file, from, to, the file's median interval) for each silence inside one file that is a hole there, in
        the claimed window (after the input was collected, when that is known), longest first. A file with no
        rhythm has none found: that is said as not proven (`completeness`), never as no hole."""
        found = [
            (sp.name, a, b, float((sp.renewal if sp.leased else sp.rhythm) or 0.0))
            for sp in self.spans
            for a, b in sp.holes(self._since)
        ] + [
            (f"{sp.name}, node {node}{RENEWALS}", a, b, interval)
            for sp in self.spans
            for node, a, b, interval in sp.node_holes(self._since)
        ]
        found.sort(key=lambda g: (g[1] - g[2], g[1], g[0]))
        return found

    def _apart(self, sp: Span) -> float:
        """What "well apart" is for this file: its own hole threshold, or the widest one when it has no rhythm."""
        return sp.threshold or float(GAP_SECONDS)

    @property
    def between(self) -> list[tuple[float, float]]:
        """Stretches no file covers, between the first and last event of them all: a rotated file that was not given
        (rt36 H3 keeps what the merged timeline used to catch). (from, to), inside the claimed window."""
        placed = sorted((w, self._apart(sp)) for sp in self.spans if (w := sp.window) is not None)
        out: list[tuple[float, float]] = []
        if not placed:
            return out
        end, least = placed[0][0][1], placed[0][1]
        for (start, stop), apart in placed[1:]:
            if start - end > min(least, apart) and (self._since is None or start > self._since):
                out.append((end, start))
            if stop > end:
                end, least = stop, apart
        return out

    @property
    def lopsided(self) -> list[tuple[str, str, float, float]]:
        """(file, "ends" or "begins", its time, the others' time) for a file that ends well before the others end,
        with no file taking over where it stops, or begins well after they begin with none leading up to it: one API
        server of several whose log stops (rt36 H3). Rotated files follow one another and are not this."""
        whole = self.window
        out: list[tuple[str, str, float, float]] = []
        if whole is None or len(self.spans) < 2:
            return out
        for sp in self.spans:
            mine = sp.window
            if mine is None:
                continue
            apart = self._apart(sp)
            others = [w for o in self.spans if o is not sp and (w := o.window) is not None]
            ends_early = whole[1] - mine[1] > apart and (self._since is None or whole[1] > self._since)
            if ends_early and not any(abs(w[0] - mine[1]) <= apart for w in others):
                out.append((sp.name, "ends", mine[1], whole[1]))
            begins_late = mine[0] - whole[0] > apart and (self._since is None or mine[0] > self._since)
            if begins_late and not any(abs(w[1] - mine[0]) <= apart for w in others):
                out.append((sp.name, "begins", mine[0], whole[0]))
        return out

    @property
    def reasons(self) -> list[str]:
        """Why this log cannot support a verdict at all, whatever is in it."""
        out: list[str] = []
        if self.since is not None and self.first is not None and self.first > self.since:
            out.append("the log begins after the input was collected, so what happened between is not in it")
        if not self.total:
            out.append("no audit event was read, so the log says nothing about what happened")
        else:
            # rt37 L3: an empty file beside a full one was read as if it had not been given.
            for sp in self.spans:
                if not sp.lines:
                    out.append(
                        f"{'the log file ' + sp.name if sp.name else 'a file of the log'} is empty: an empty file is "
                        "not a log in which nothing happened"
                    )
        if self.unread:
            out.append(f"{self.unread} line(s) of the log could not be read as audit events")
        if self.duplicated:
            out.append(
                f"{self.duplicated} of them give one key twice in an object: json.loads keeps the last copy and "
                "another reader the first, so neither is taken"
            )
        if self.unjudged:
            n = sum(self.unjudged.values())
            some = ", ".join(f"{fld} {val}" for (_, fld, val) in sorted(self.unjudged)[:5])
            out.append(
                f"{n} audit event(s) carry a value kube-noob has no decision for ({some}"
                f"{', ...' if len(self.unjudged) > 5 else ''}): what they did is not judged, so it is not known to "
                "be nothing"
            )
        if self.since is not None and self.last is not None and self.last < self.since:
            out.append("the log ends before the input was collected, so it says nothing about what came after")
        if _ADMIN_ONLY in self.export_notes:
            out.append(
                "the log is AKS's kube-audit-admin, which leaves out every get and list: a token used to read is not "
                "in it (export kube-audit)"
            )
        if "page" in self.export_notes:
            out.append("the export is one page of a longer answer (it carries a next token): the rest is not in it")
        if self.cut:
            out.append(
                f"{self.cut} line(s) of the log stop in the middle of an event: the file was cut off while it was "
                "written or copied, and what followed is not in it"
            )
        holes = self.holes
        leased = {sp.name for sp in self.spans if sp.leased}
        for name, start, end, rhythm in holes[:GAP_REASONS]:
            if rhythm and name.endswith(RENEWALS):
                beside = (
                    f"{(end - start) / rhythm:,.0f} times the {rhythm:.3g} s at which that node's kubelet renewed its "
                    "Lease, while the rest of the file went on and the node controller wrote nothing about the node: "
                    "a node that is down is marked, so lines are missing"
                )
            elif rhythm and name in leased:
                beside = (
                    f"{(end - start) / rhythm:,.0f} times the {rhythm:.3g} s at which each node's kubelet renewed its "
                    f"Lease in it, longer than the {LEASE_FACTOR * rhythm:.3g} s a Lease lasts: no node outage stops "
                    "every renewal at once"
                )
            elif rhythm:
                beside = f"{(end - start) / rhythm:,.0f} times its median interval of {rhythm:.3g} s"
            else:
                beside = "in a file whose events otherwise come within the same instant"
            if name.endswith(RENEWALS):
                where, _, node = name.removesuffix(RENEWALS).rpartition(", node ")
                out.append(
                    f"the log{_in(where)} holds no renewal of node {node}'s Lease between {_shown(start)} and "
                    f"{_shown(end)} ({_span(end - start)}), {beside}: lines were deleted or dropped there, so what "
                    "happened then may not be in it"
                )
                continue
            out.append(
                f"the log{_in(name)} holds no event between {_shown(start)} and {_shown(end)} ({_span(end - start)}), "
                f"{beside}: a rotated file that was not given, or events the pipeline dropped, so what happened then "
                "is not in it"
            )
        if len(holes) > GAP_REASONS:
            out.append(f"and {len(holes) - GAP_REASONS} more silence(s) in the log that are holes by the same rule")
        for start, end in self.between[:GAP_REASONS]:
            out.append(
                f"no file of the log holds an event between {_shown(start)} and {_shown(end)} ({_span(end - start)}): "
                "a rotated file that was not given, so what happened then is not in it"
            )
        for name, how, mine, theirs in self.lopsided[:GAP_REASONS]:
            away = abs(theirs - mine)
            out.append(
                f"the log{_in(name)} {how} at {_shown(mine)}, {_span(away)} "
                + ("before the other files end" if how == "ends" else "after the other files begin")
                + f" ({_shown(theirs)}), and no file takes over from it: if it is one API server's log among several, "
                "what that server served then is not in it"
            )
        for unread in (self.policy_unread or [])[:MAX_LISTED]:
            out.append(f"the audit policy {unread}, so what the log shows cannot be told from it")
        for gap in (self.blind or [])[:MAX_LISTED]:
            out.append(f"the audit policy does not write {gap}, so the log cannot show it")
        if self.blind and len(self.blind) > MAX_LISTED:
            out.append(f"and {len(self.blind) - MAX_LISTED} more requests the audit policy does not write")
        return out


def _in(name: str) -> str:
    return f" file {name}" if name else ""


def _shown(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def _span(seconds: float) -> str:
    whole = int(seconds)
    hours, minutes = whole // 3600, (whole % 3600) // 60
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {whole % 60} s"


def _time(value: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(value) if isinstance(value, str) else None
        # A time whose offset takes it out of the calendar parses and then fails to compare: read it as no time.
        return when.astimezone(UTC) if when is not None and when.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def parse_time(value: str) -> datetime:
    """An RFC 3339 time with a zone, or ConfigError."""
    when = _time(value)
    if when is None:
        raise ConfigError(f"not a time with a zone, such as 2026-12-08T10:00:00Z: {value!r}")
    return when


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _event(body: dict[str, Any]) -> Event:
    ref, user = body.get("objectRef"), body.get("user")
    ref = ref if isinstance(ref, dict) else {}
    user = user if isinstance(user, dict) else {}
    # The account a request acted as is the one impersonated, not the one that asked to impersonate it.
    presented = _bound(user)
    who = _text(user.get("username"))
    unbound = who if who.startswith("system:serviceaccount:") and not presented[1] else ""
    acted = body.get("impersonatedUser")
    user = acted if isinstance(acted, dict) and isinstance(acted.get("username"), str) else user
    code = _get(body, "responseStatus", "code")
    notes = body.get("annotations")
    reason = notes.get("authorization.k8s.io/reason") if isinstance(notes, dict) else None
    extra = user.get("extra")
    pods = extra.get(_POD_NAME) if isinstance(extra, dict) else None
    sources = body.get("sourceIPs")
    remote = sources[-1] if isinstance(sources, list) and sources and isinstance(sources[-1], str) else ""
    at = _text(body.get("stageTimestamp")) or _text(body.get("requestReceivedTimestamp"))
    return Event(
        when=_time(at),
        at=at,
        verb=_text(body.get("verb")).lower(),
        group=_text(ref.get("apiGroup")),
        resource=_text(ref.get("resource")),
        sub=_text(ref.get("subresource")),
        ns=_text(ref.get("namespace")),
        name=_text(ref.get("name")),
        user=_text(user.get("username")),
        code=code if isinstance(code, int) and not isinstance(code, bool) else None,
        reason=_text(reason),
        pod=_text(pods[0]) if isinstance(pods, list) and pods else "",
        uri=_text(body.get("requestURI")),
        request=(_text(body.get("auditID")), _text(body.get("requestReceivedTimestamp"))),
        source=_address(remote),
        token=presented,
        unbound=unbound,
        authenticated=_text(body.get("user", {}).get("username")) if isinstance(body.get("user"), dict) else "",
        psa_violation=_annotation(notes, _PSA_VIOLATIONS),
        psa_exempt=_annotation(notes, _PSA_EXEMPT) or _annotation(notes, _PSA_ERROR),
        vap_failed=_vap_failed(notes.get(_VAP_FAILURE)) if isinstance(notes, dict) else (),
        decision=_text(notes.get("authorization.k8s.io/decision")) if isinstance(notes, dict) else "",
    )


def _annotation(notes: Any, key: str) -> str:
    if not isinstance(notes, dict) or key not in notes:
        return ""
    value = notes[key]
    return value.strip() if isinstance(value, str) and value.strip() else UNREADABLE


def _vap_failed(value: Any) -> tuple[str, ...]:
    """The ValidatingAdmissionPolicies a request failed and was let through anyway. The annotation is a JSON list of
    `{message, policy, binding, expressionIndex, validationActions}`; one that does not read as that is a failure of
    a policy nobody can name, never none (G498)."""
    if value is None:
        return ()
    try:
        items = loads_bounded(value, object_pairs_hook=unique_keys) if isinstance(value, str) else None
    except (ValueError, RecursionError):
        items = None
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list) or not items:
        return ("(a validation failure annotation kube-noob could not read)",)
    out: list[str] = []
    for item in items:
        policy = item.get("policy") if isinstance(item, dict) else None
        actions = item.get("validationActions") if isinstance(item, dict) else None
        if isinstance(actions, list) and "Deny" in actions:
            continue  # denied: the request did not happen, and its status says so
        out.append(policy if isinstance(policy, str) and policy else "(a policy the annotation does not name)")
    return tuple(out)


def _bound(user: dict[str, Any]) -> tuple[str, str, str]:
    """(account, pod, pod UID) of a ServiceAccount token bound to a pod; empty for any other credential."""
    name, extra = _text(user.get("username")), user.get("extra")
    if not name.startswith("system:serviceaccount:") or not isinstance(extra, dict):
        return ("", "", "")
    pods, uids = extra.get(_POD_NAME), extra.get(_POD_UID)
    pod = _text(pods[0]) if isinstance(pods, list) and pods else ""
    uid = _text(uids[0]) if isinstance(uids, list) and uids else ""
    return (name, pod, uid) if pod else ("", "", "")


def _address(text: str) -> str:
    """One spelling per address: two spellings of one IPv6 address, and an IPv4 address written as IPv4-mapped IPv6
    by whatever re-processed the log (rt4 F3), compare equal."""
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return text.strip()
    mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
    return str(mapped or ip)


def _unjudged(e: Event) -> list[tuple[str, str]]:
    """(field, value) for each value of an event that no table decides (G536). An event with no resource is a
    non-resource request (discovery, health), whose verb is the HTTP method's and names no object."""
    if not e.resource:
        return []
    out: list[tuple[str, str]] = []
    if enums.AUDIT_VERB.decide(e.verb) not in {enums.READ, enums.WRITE}:
        out.append((enums.AUDIT_VERB.field, enums.shown(e.verb)))
    if not e.group and e.resource == "pods" and e.sub and enums.POD_SUBRESOURCE.decide(e.sub) is None:
        out.append((enums.POD_SUBRESOURCE.field, enums.shown(e.sub)))
    return out


def _matters(e: Event) -> bool:
    """Whether an event can bear on any verdict; the rest are counted and not kept."""
    return (
        e.verb in _WRITES
        or e.sub in enums.ENTERING | {"proxy"}
        or (e.user.startswith("system:serviceaccount:") and bool(e.pod or e.reason))
        # A request made with a pod's bound token, whoever it impersonated: the token was still presented (rt18 H1).
        or bool(e.token[1])
        # And with an account's token that names no pod, unless a control-plane controller's (G549).
        or (bool(e.unbound) and not e.unbound.startswith(_CONTROL_PLANE))
    )


#: The namespaces whose ServiceAccounts the control plane's own controllers run as, each with an unbound token on
#: every request they make: a reviewed workload does not run as one, and keeping them all would keep the whole log.
_CONTROL_PLANE = ("system:serviceaccount:kube-system:", "system:serviceaccount:openshift-infra:")


#: How deep a managed service's envelope may nest an audit event: a record list, its record, its string payload.
_MAX_WRAPPING = 4


#: What `_unwrapped` gives for a payload in which an object gives one key twice (G542): unread, and named so.
_TWICE = object()

_LISTS = ("records", "events", "logEvents")
_PAYLOADS = ("message", "log")
#: AKS's audit category that leaves out get and list: a token used to read is not in it (rt15 F2).
_ADMIN_ONLY = "kube-audit-admin"
#: Keys a page of a longer CloudWatch Logs answer carries: the rest of the log is on the pages not given (rt15 F3).
_MORE = ("nextToken", "NextToken", "nextForwardToken")


def _unwrapped(
    body: Any, depth: int = 0, notes: set[str] | None = None, rescue: Callable[[str], Any] | None = None
) -> list[Any]:
    """The audit events one parsed line holds (G501). A managed control plane's export wraps each event:

    - an `EventList` (`kubectl get --raw` and some collectors): `items`;
    - AKS diagnostic settings to a storage account or Event Hub (categories `kube-audit`, `kube-audit-admin`):
      `records[]`, or one record per line, with the event as a JSON string in `properties.log`;
    - EKS control plane logging in CloudWatch Logs: `aws logs filter-log-events` writes `events[]` (`jq -c` it: the
      reader takes one JSON value per line), a subscription `logEvents[]`, each with the event as a JSON string in
      `message`; a log forwarder writes `message` (or `log`) on its own.

    An envelope that holds more than one candidate (two lists, a list and a payload, an event beside a payload) is
    unread: reading the first would drop the rest (rt15 F1). A forwarder's line from a container other than the API
    server is unread: a pod's own output could otherwise write events (rt15 F4). ``notes`` collects what the envelopes
    say about the log as a whole (an admin-only category, a page of a longer answer). Anything that unwraps to
    something that is not an event is kept as it is, so the reader counts it unread. ``rescue`` is given the text of an
    event that cannot be read whole."""
    if depth >= _MAX_WRAPPING or not isinstance(body, dict):
        return [body] if depth < _MAX_WRAPPING else [None]
    if notes is not None:
        if body.get("category") == _ADMIN_ONLY:
            notes.add(_ADMIN_ONLY)
        if any(body.get(k) for k in _MORE):
            notes.add("page")
    lists = [k for k in _LISTS if isinstance(body.get(k), list)]
    props = body.get("properties")
    strings = [props.get("log")] if isinstance(props, dict) and "log" in props else []
    strings += [body[k] for k in _PAYLOADS if k in body]
    if body.get("kind") == "EventList":
        items = body.get("items")
        return list(items) if isinstance(items, list) and not lists and not strings else [None]
    if "auditID" in body:
        return [body] if not lists and not strings else [None]
    if len(lists) + len(strings) > 1:
        return [None]
    if lists:
        return [e for item in body[lists[0]] for e in _unwrapped(item, depth + 1, notes, rescue)]
    if strings:
        kube = body.get("kubernetes")
        container = kube.get("container_name") if isinstance(kube, dict) else None
        if isinstance(container, str) and "apiserver" not in container:
            return [None]
        raw = strings[0]
        if not (isinstance(raw, str) and raw.lstrip().startswith("{")):
            return [None]
        try:
            inner = loads_bounded(raw, object_pairs_hook=unique_keys)
        except DuplicateKey:
            return [rescue(raw) if rescue else _TWICE]
        except (ValueError, RecursionError):
            return [rescue(raw) if rescue else None]
        return _unwrapped(inner, depth + 1, notes, rescue)
    return [body]


def _named(files: Iterable[tuple[str, Iterable[str]]], log: Log) -> Iterable[str]:
    """Every line of every file in turn, opening a :class:`Span` in ``log`` as each file begins."""
    for name, lines in files:
        log.spans.append(Span(name))
        yield from lines


def read(
    lines: Iterable[str] = (), *, since: str | None = None, files: Iterable[tuple[str, Iterable[str]]] | None = None
) -> Log:
    """An audit log, one event per line (or an EventList on one line). ``since`` is when the input was collected.
    ``files``: the same log as (name, lines) per file, so that each file's own window and silences are judged
    (rt36 H3); ``lines`` alone is one file."""
    log = Log(since=parse_time(since) if since is not None else None)
    digest = hashlib.sha256()
    seen: set[str] = set()
    received: list[Event] = []
    for n, line in enumerate(_named(files if files is not None else [("", lines)], log), start=1):
        if not n % 4096:
            # Under a run's budget the evidence counts against its time too (G524, rt30 M3); nothing without one.
            limits.check_time("reading the audit log", evidence=True)
        text = line.strip()
        digest.update(text.encode("utf-8", "replace") + b"\n")
        if not text:
            continue
        log.spans[-1].lines += 1
        # `oc adm node-logs` writes the node's name before each event.
        start = text.find("{")
        try:
            # A key given twice is refused (G542): json.loads keeps the last copy, another reader the first.
            body = loads_bounded(text[start:], object_pairs_hook=unique_keys) if start >= 0 else None
        except DuplicateKey:
            body = _TWICE
        except (ValueError, RecursionError):
            body = None
            if start >= 0 and not text.endswith(("}", "]")):
                # Begun and never closed: cut off, not merely unreadable (G528). Counted under `unread` too.
                log.cut += 1
        for item in [body] if body is _TWICE else _unwrapped(body, notes=log.export_notes):
            if item is _TWICE:
                log.duplicated += 1
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str) or "auditID" not in item:
                log.unread += 1
                continue
            event = _event(item)
            shape = _shape(item, event)
            if shape is not None:
                if shape in log.shapes or len(log.shapes) < MAX_SHAPES:
                    log.shapes[shape] = log.shapes.get(shape, 0) + 1
                else:
                    log.shapes_dropped += 1
            for fld, value in _unjudged(event):
                key = ("audit-log", fld, value)
                log.unjudged[key] = log.unjudged.get(key, 0) + 1
            if event.when is not None:
                log.spans[-1].times.append(event.when.timestamp())
                if (
                    event.resource == "leases"
                    and event.ns == "kube-node-lease"
                    and event.verb in {"update", "patch"}
                    and event.name
                    and event.authenticated == f"system:node:{event.name}"
                    and item.get("stage") in {None, "ResponseComplete"}
                    and not event.refused
                ):
                    log.spans[-1].leases.setdefault(event.name, []).append(event.when.timestamp())
                if (
                    event.resource == "nodes"
                    and not event.group
                    and event.name
                    and event.sub in {"", "status"}
                    and event.verb in {"update", "patch"}
                    and event.authenticated in NODE_CONTROLLERS
                    and not event.refused
                ):
                    log.spans[-1].marked.setdefault(event.name, []).append(event.when.timestamp())
            else:
                log.spans[-1].undated += 1
            if event.source and (event.source in log.sources or len(log.sources) < MAX_SOURCES):
                log.sources.add(event.source)
                if event.when is not None:
                    stamp = event.when.timestamp()
                    log.last_from[event.source] = max(stamp, log.last_from.get(event.source, stamp))
            if item.get("stage") == "RequestReceived":
                # Nothing is decided yet, and the same request is logged again when it is -- unless the audit policy
                # omits later stages. Somebody entering a pod is kept even so; its answer, if logged, refuses it.
                if _entering(event) is None and _reached(event) is None and not _minted(event):
                    continue
                received.append(event)
                continue
            if event.when is not None:
                log.first = event.when if log.first is None else min(log.first, event.when)
                log.last = event.when if log.last is None else max(log.last, event.when)
            # A client may choose its own audit ID, so an ID seen before hides nothing: it is counted once, and every
            # event that bears on a verdict is kept (G479, second red team).
            audit_id = str(item["auditID"])
            if audit_id not in seen:
                seen.add(audit_id)
                log.total += 1
            honoured = event.dry_run and _entering(event) is None and _reached(event) is None and not _minted(event)
            if _matters(event) and not honoured:
                log.events.append(event)
    # A request is matched to its own answer, never to another request on the same pod by the same user: any refused
    # request (a 400 for a container that does not exist, earlier or later) used to erase a live session (rt3 F1).
    answered = {(e.request, e.what, e.user) for e in log.events}
    for e in received:
        # Received and answered later: the answer, kept or refused, is in the log already.
        if (e.request, e.what, e.user) not in answered:
            log.events.append(e)
            log.total += 1
            if e.when is not None:
                log.first = e.when if log.first is None else min(log.first, e.when)
                log.last = e.when if log.last is None else max(log.last, e.when)
    log.digest = digest.hexdigest()
    return log


def _after(log: Log, e: Event) -> bool:
    """Not shown to be from before the input was collected: what came before is already in it. The audit log's
    clock and the collector's may disagree by ``CLOCK_SLACK``: an event that close before `--collected-at` may be
    after it (G560)."""
    return (
        log.since is None
        or e.when is None
        or e.when.timestamp() > log.since.timestamp() - CLOCK_SLACK
        or _entering(e) is not None
        # A kubelet call and a node debugging pod leave nothing in the manifests, and a token minted before the review
        # is still valid after it (rt5 F3).
        or _reached(e) is not None
        or _minted(e)
    )


_PLURALS = {kind: resource for resource, kind in LIVE_RESOURCES.items()}
_HeldKey = tuple[str, str, str, str]


def _plural(kind: str) -> str:
    """The resource name a kind is served under: the API's own table first, else the regular English plural."""
    if kind in _PLURALS:
        return _PLURALS[kind]
    low = kind.lower()
    if low.endswith("y") and low[-2:-1] not in "aeiou":
        return low[:-1] + "ies"
    if low.endswith(("ss", "sh", "ch", "x")):
        return low + "es"
    return low if low.endswith("s") else low + "s"


def _held(docs: Iterable[Any]) -> set[_HeldKey]:
    """(API group, resource, namespace, name) of every object the input holds; "*" for a namespaced object that names
    no namespace, which `kubectl apply -n` would put anywhere."""
    out: set[_HeldKey] = set()
    stack = list(docs)
    while stack:
        d = stack.pop()
        if not isinstance(d, dict):
            continue
        if isinstance(d.get("items"), list):
            stack.extend(d["items"])
            continue
        kind, api = d.get("kind"), d.get("apiVersion")
        name = _get(d, "metadata", "name")
        if not isinstance(kind, str) or not isinstance(api, str) or not isinstance(name, str) or not name:
            continue
        group = api.rpartition("/")[0]
        ns = _get(d, "metadata", "namespace")
        out.add((group, _plural(kind), ns if isinstance(ns, str) and ns else "*", name))
    return out


def _unheld(log: Log, held: set[_HeldKey]) -> list[tuple[Event, str]]:
    """Writes the log dates before the input was collected that the input contradicts (Fable FP-3, G548): the last
    accepted write to each named object before `--collected-at`, where it created or changed an object the input
    does not hold, or deleted one it still holds. "Already in the input" is then not so: the input was read earlier
    than it says, or a clock is off. A change to an object the input holds cannot be told apart, and is left alone."""
    last: dict[tuple[str, str, str, str], tuple[datetime, Event]] = {}
    for e in log.events:
        if (
            _after(log, e)
            or e.refused
            or e.sub
            or not e.name
            or e.when is None
            or e.verb not in {"create", "update", "patch", "delete"}
        ):
            continue
        key = (e.group, e.resource, e.ns, e.name)
        if key not in last or e.when >= last[key][0]:
            last[key] = (e.when, e)
    out: list[tuple[Event, str]] = []
    for (group, resource, ns, name), (_, e) in sorted(last.items(), key=lambda kv: kv[0]):
        there = (group, resource, ns or "*", name) in held or (group, resource, "*", name) in held
        if e.verb == "delete" and there:
            out.append((e, "the input still holds it"))
        elif e.verb != "delete" and not there:
            out.append((e, "the input does not hold it"))
    return out


def _minted(e: Event) -> bool:
    """A token minted through TokenRequest by anybody but a kubelet. The kubelet asks for its own pods' projected
    tokens; an impersonated node is not a kubelet (rt5 F5)."""
    return (
        not e.group
        and e.resource == "serviceaccounts"
        and e.sub == "token"
        and e.verb == "create"
        and not e.refused
        and not (e.user.startswith("system:node:") and e.authenticated == e.user)
    )


def _entering(e: Event) -> tuple[str, str] | None:
    """(namespace, pod) when the event puts somebody inside a running pod: exec, attach, a port forwarded into it or a
    request proxied to it (G536: `enums.POD_SUBRESOURCE`, any verb -- a WebSocket upgrade is a get), an ephemeral
    container, or the kubelet's own exec reached through `nodes/proxy`. None otherwise. A manifest carries no trace of
    any of them, so one from before the input was collected is not in the input either."""
    if not e.group and e.resource == "pods" and e.sub in enums.ENTERING - {"ephemeralcontainers"}:
        return e.ns, e.name
    if not e.group and e.resource == "pods" and e.sub == "ephemeralcontainers" and e.verb in _WRITES:
        return e.ns, e.name
    if not e.group and e.resource == "nodes" and e.sub == "proxy":
        found = _KUBELET_ENTRY.match(_kubelet_path(e))
        if found:
            return found.group(2), found.group(3)
    return None


def _kubelet_path(e: Event) -> str:
    """The kubelet path a `nodes/proxy` request named: after `/proxy/`, decoded, slashes collapsed, no query."""
    found = re.match(r"^/api/v1/nodes/[^/]+/proxy(/.*)?\Z", e.uri.partition("?")[0])
    path = (found.group(1) or "") if found else ""
    for _ in range(3):  # a path encoded twice is still that path
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    # The API server joins the path with path.Join, so `pods/../exec` reaches the kubelet's /exec (rt5 F1).
    return posixpath.normpath("/" + re.sub(r"/+", "/", path)).strip("/")


def _kubelet_query(e: Event) -> dict[str, list[str]]:
    return parse_qs(unquote(e.uri.partition("?")[2]))


def _node_name(name: str) -> str:
    """The node a `nodes/<name>/proxy` request reaches: `<name>`, `<name>:<port>` or `<scheme>:<name>:<port>`
    (SplitSchemeNamePort; rt5 F2)."""
    parts = name.split(":")
    return parts[1] if len(parts) == 3 else parts[0]


def _how(e: Event) -> str:
    if e.resource == "nodes":
        return (
            "copied its memory to the node (the kubelet's checkpoint)"
            if _kubelet_path(e).startswith("checkpoint/")
            else "ran a command in it through its kubelet"
        )
    return {
        "exec": "ran a command in it",
        "attach": "attached to it",
        "portforward": "forwarded a port into it",
        "proxy": "sent a request to its ports through the API server",
    }.get(e.sub, "added a container to it")


def _on_node(w: _Workloads, node: str) -> list[str]:
    """The workloads that run, or may run, on this node: a Pod placed there, and every workload not placed at all."""
    if node == "*":
        return [ref for ref, _ in w.sites]
    return [ref for ref, s in w.sites if str(s.spec.get("nodeName") or "") in {"", node}]


def _reached(e: Event) -> tuple[str, str] | None:
    """(node, what was done) for a request that reached a node's kubelet, or put a pod on the node with its
    namespaces and root filesystem, other than entering one pod (G489)."""
    if not e.group and e.resource == "nodes" and e.sub == "proxy":
        path = _kubelet_path(e)
        word = path.partition("/")[0]
        # `/logs/?query=` runs the node's log query, a command-injection path on Windows nodes (CVE-2024-9042).
        queried = word == "logs" and "query" in _kubelet_query(e)
        if (word in _KUBELET_HARMLESS and not queried) or _entering(e) is not None:
            return None
        return _node_name(e.name), f"called the kubelet's /{path[:120]}"
    if not e.group and e.resource == "pods" and not e.sub and e.verb == "create":
        found = _NODE_DEBUGGER.match(e.name)
        if found:
            return found.group(1), f"started a node debugging pod {e.ns}/{e.name}"
        if e.ns.startswith("openshift-debug-") and _OC_DEBUGGER.match(e.name):
            # `oc debug node/<node>` shortens the node's name into the pod's, so it may be any node.
            return "*", f"started a node debugging pod {e.ns}/{e.name}"
    return None


class _Workloads:
    def __init__(self, sites: list[tuple[str, _Site]]) -> None:
        self.sites = sites
        self.namespaces = {_ns(s.obj) for _, s in sites}
        self.by_account: dict[tuple[str, str], list[str]] = {}
        # Indexes, each in the sites' own order: every reader used to scan every site per event, so an audit log of
        # 100k events over 5,000 workloads took nine minutes (G503).
        self.everyone = [ref for ref, _ in sites]
        self.by_ns: dict[str, list[tuple[str, _Site]]] = {}
        self.by_kind_ns_name: dict[tuple[Any, str, str], list[str]] = {}
        self._owners: dict[str, list[tuple[str, str]]] = {}
        self._placed: dict[tuple[str, str], list[str]] = {}
        self._pods: dict[tuple[str, str], dict[str, Any]] = {}
        for ref, s in sites:
            sa = s.spec.get("serviceAccountName") or s.spec.get("serviceAccount") or "default"
            self.by_account.setdefault((_ns(s.obj), str(sa)), []).append(ref)
            ns, name, kind = _ns(s.obj), _name(s.obj), s.obj.get("kind")
            self.by_ns.setdefault(ns, []).append((ref, s))
            self.by_kind_ns_name.setdefault((kind, ns, name), []).append(ref)
            if kind != "Pod":
                self._owners.setdefault(ns, []).append((ref, name))
            else:
                self._pods[(ns, name)] = s.obj

    def _controllers(self, ns: str, pod: str) -> list[str]:
        """The workloads in the input that own an exported Pod, by its ownerReferences (G516): a ReplicaSet or Job the
        input holds, else the Deployment or CronJob whose name the ReplicaSet's or Job's is made from."""
        out: list[str] = []
        refs = (self._pods.get((ns, pod)) or {}).get("metadata", {}) or {}
        for owner in refs.get("ownerReferences") or []:
            if not isinstance(owner, dict):
                continue
            kind, name = str(owner.get("kind") or ""), str(owner.get("name") or "")
            direct = self.by_kind_ns_name.get((kind, ns, name), [])
            if direct:
                out += direct
            elif kind in ("ReplicaSet", "Job") and "-" in name:
                parent = "Deployment" if kind == "ReplicaSet" else "CronJob"
                out += self.by_kind_ns_name.get((parent, ns, name.rsplit("-", 1)[0]), [])
        return out

    def of_pod(self, ns: str, pod: str) -> list[str]:
        """The workloads a pod of this name belongs to: the Pod itself when the input holds it, together with the
        workload that owns it (G516: an exported Pod used to keep its Deployment out of every runtime reading, so a
        command run in it left the Deployment contained), else the workload with the longest name the pod's begins
        with."""
        hit = self._placed.get((ns, pod))
        if hit is None:
            exact = self.by_kind_ns_name.get(("Pod", ns, pod), [])
            if exact:
                hit = list(dict.fromkeys([*exact, *self._controllers(ns, pod)]))
            else:
                # A generated name is cut to 58 characters before its random suffix, so a long owner's name is cut.
                fits = [
                    (ref, name) for ref, name in self._owners.get(ns, []) if name and pod.startswith(f"{name}-"[:58])
                ]
                # Ranked by the part of the name the pod can carry: two names that agree on their first 58
                # characters are the same to the pod, and both are named (rt18 M2).
                longest = max((len(f"{name}-"[:58]) for _, name in fits), default=0)
                hit = [ref for ref, name in fits if len(f"{name}-"[:58]) == longest]
            self._placed[(ns, pod)] = hit
        return list(hit)


def _touches(e: Event, w: _Workloads) -> dict[str, tuple[str, ...]]:
    """workload -> the objectives this write leaves unsettled."""
    everyone = w.everyone
    here = [ref for ref, _ in w.by_ns.get(e.ns, [])]
    if e.resource == "namespaces" and not e.group:
        named = e.name or e.ns
        return {ref: ("RC-5",) for ref, _ in w.by_ns.get(named, [])}
    if e.group == "certificates.k8s.io" and e.resource == "certificatesigningrequests" and e.sub == "approval":
        # A new client identity with whatever name and groups it asked for; a metadata-level log does not show which.
        # The controllers that approve kubelets' own certificates are exempt (G491).
        return {} if e.user in _CSR_APPROVERS else dict.fromkeys(everyone, ("RC-2", "RC-3", "RC-5"))
    if e.sub and e.sub != "ephemeralcontainers":
        return {}
    if e.group == "apiregistration.k8s.io" and e.resource == "apiservices":
        # A whole API group routed to a service of somebody's choosing, which answers for it (G491).
        return {} if e.user == "system:apiserver" else dict.fromkeys(everyone, ("RC-5",))
    if e.group in _NETWORK_GROUPS and _NETWORK_RESOURCES.search(e.resource):
        # A policy of any namespace in the input: it may be the one that kept a pod here from reaching a pod there.
        return dict.fromkeys(everyone, ("RC-4",)) if not e.ns or e.ns in w.namespaces else {}
    if e.group in _CLOUD_GROUPS:
        return dict.fromkeys(everyone, ("RC-8",))
    if e.group in {"rbac.authorization.k8s.io", "authorization.openshift.io"}:
        # Only the API server reconciling its own defaults at start-up is exempt; a name is no exemption.
        return {} if e.user == "system:apiserver" else dict.fromkeys(everyone, ("RC-2", "RC-3", "RC-5"))
    if e.group in _ADMISSION_GROUPS or (e.group == "kyverno.io" and e.resource in _KYVERNO):
        return dict.fromkeys(everyone, ("RC-5",))
    if e.resource == "serviceaccounts" and not e.group:
        return dict.fromkeys(here, ("RC-2", "RC-3"))
    kind = _WORKLOADS.get(e.resource)
    if kind is None or e.user in _CONTROLLERS:
        return {}
    if kind == "Pod":
        mine = w.of_pod(e.ns, e.name)
        if mine and e.verb in {"patch", "update"}:
            return dict.fromkeys(mine, ("RC-1",))
        if e.verb == "delete":
            return {}
    else:
        mine = list(w.by_kind_ns_name.get((kind, e.ns, e.name), []))
        if mine:
            return dict.fromkeys(mine, ("RC-1", "RC-2", "RC-3", "RC-4"))
    # A workload the review never saw, created or changed in a namespace it read: the input was not all there was.
    return (
        dict.fromkeys(everyone, ("RC-4",))
        if e.verb not in {"delete", "deletecollection"} and e.ns in w.namespaces
        else {}
    )


RUNNING_BASIS = "running pods' spec and status, as read by kube_noob.containment.runtime"


def running(sites: list[tuple[str, _Site]], *, input_digest: str) -> dict[str, list[Edge]]:
    """Exported Pods whose running state is not the reviewed spec (G488): an ephemeral container (only the
    `ephemeralcontainers` subresource adds one, and it stays), a status for a container the spec does not name, and a
    first process observed as UID 0. Each is undetermined; a Pod with no status, and a manifest from git, show
    nothing either way. A non-zero UID proves nothing, since a privileged process can change its identity."""
    out: dict[str, list[Edge]] = {}

    def add(ref: str, dst: str, field: str) -> None:
        edge = Edge(
            f"workload:{ref}", dst, "can", "undetermined", Source("manifest", input_digest, field), RUNNING_BASIS
        )
        out.setdefault(ref, []).append(edge)

    for ref, site in sites:
        pod = site.obj
        if pod.get("kind") != "Pod":
            continue
        name = _name(pod)
        spec, status = pod.get("spec"), pod.get("status")
        spec = spec if isinstance(spec, dict) else {}
        status = status if isinstance(status, dict) else {}
        debuggers = {
            str(c.get("name"))
            for key, field in (("ephemeralContainers", spec), ("ephemeralContainerStatuses", status))
            for c in _list(field.get(key))
            if isinstance(c, dict)
        }
        for d in sorted(debuggers):
            add(ref, f"running:ephemeral container {d} was added to pod {name} after it started", "ephemeralContainers")
        named = {
            str(c.get("name"))
            for key in ("initContainers", "containers", "ephemeralContainers")
            for c in _list(spec.get(key))
            if isinstance(c, dict)
        }
        for key in ("initContainerStatuses", "containerStatuses"):
            for c in _list(status.get(key)):
                if not isinstance(c, dict):
                    continue
                cname = str(c.get("name"))
                if spec and cname not in named:
                    add(ref, f"running:pod {name} reports container {cname}, which its spec does not name", key)
                user = c.get("user")
                linux = user.get("linux") if isinstance(user, dict) else None
                uid = linux.get("uid") if isinstance(linux, dict) else None
                field = f"status.{key}[].user"
                if user is None or (isinstance(user, dict) and "linux" not in user):
                    pass  # not reported, or a Windows container: nothing either way
                elif not isinstance(uid, int) or isinstance(uid, bool):
                    # The API writes an integer; a shape nobody reads must not read as not-root (rt5 F5).
                    add(ref, f"running:container {cname} of pod {name} reports a user kube-noob cannot read", field)
                elif uid == 0:
                    dst = f"running:container {cname} of pod {name} runs its first process as UID 0"
                    add(ref, dst, f"{field}.linux.uid")
    return out


#: Labels that name the version of a template a pod was made from.
_REVISIONS = ("pod-template-hash", "controller-revision-hash")


def drifted(sites: list[tuple[str, _Site]], *, input_digest: str) -> dict[str, list[Edge]]:
    """Pods made from one template that run different images (G483): a tag somebody moved is pulled again when a pod
    restarts, so two replicas of one reviewed spec are two programs, and only the running Pods' status says so. Read
    from `status.*Statuses[].imageID`; pods with no status, and one pod on its own, show nothing either way."""
    running: dict[tuple[str, str, str, str], dict[str, list[str]]] = {}
    for ref, site in sites:
        pod = site.obj
        if pod.get("kind") != "Pod":
            continue
        labels = _get(pod, "metadata", "labels")
        revision = next((str(labels[k]) for k in _REVISIONS if k in labels), "") if isinstance(labels, dict) else ""
        owners = _get(pod, "metadata", "ownerReferences")
        owner = next(
            (f"{o.get('kind')}/{o.get('name')}" for o in _list(owners) if isinstance(o, dict) and o.get("controller")),
            "",
        )
        if not owner:
            continue
        for part in ("initContainerStatuses", "containerStatuses"):
            for c in _list(_get(pod, "status", part)):
                image = c.get("imageID") if isinstance(c, dict) else None
                if isinstance(image, str) and image:
                    # The same image under two registries' names is the same image: the digest is what runs.
                    digest = image.rpartition("@")[2].rpartition("://")[2]
                    key = (_ns(pod), owner, revision, str(c.get("name")))
                    running.setdefault(key, {}).setdefault(digest, []).append(ref)
    out: dict[str, list[Edge]] = {}
    for (_, owner, _, container), images in sorted(running.items()):
        if len(images) < 2:
            continue
        dst = f"running:container {container} of {owner} runs {len(images)} different images from one template"
        for ref in sorted({r for refs in images.values() for r in refs}):
            source = Source("manifest", input_digest, "status.containerStatuses[].imageID")
            out.setdefault(ref, []).append(Edge(f"workload:{ref}", dst, "can", "undetermined", source, DRIFT_BASIS))
    return out


def _entry(e: Event, **more: str) -> dict[str, str]:
    return {"what": e.what, "verb": e.verb, "by": e.user, "at": e.at, **more}


#: OVN-Kubernetes keeps each node's pod subnets here, not in `spec.podCIDR` (OpenShift): `{"default": CIDR or [CIDR]}`.
NODE_SUBNETS = "k8s.ovn.org/node-subnets"
_Net = ipaddress.IPv4Network | ipaddress.IPv6Network
#: Node name -> (its pod CIDRs, its addresses); None for a name the input gives twice.
_NodeFacts = dict[str, tuple[list[_Net], set[str]] | None]


@dataclass
class _Placed:
    """What the input says about where one pod is (G487, G542)."""

    uid: str
    addresses: set[str]
    #: Why these addresses are not taken as the pod's own: "" when nothing in the input contradicts them.
    doubt: str = ""
    #: Whether anything but the Pod itself -- its node's pod CIDR or addresses, a Hubble flow -- agreed with its pod
    #: IPs, the address a request from the pod comes from.
    checked: bool = False
    #: Its own pod IPs (not its node's), and when it started (`status.startTime`): before then, an address of its
    #: own was another pod's (G557). None when the status does not say.
    own: frozenset[str] = frozenset()
    started: float | None = None
    started_at: str = ""

    def theirs(self, address: str, when: datetime | None) -> bool:
        """Whether a request from ``address`` at ``when`` came from this pod or its node: an address of its own only
        once it had started (G557). Its node's addresses were the node's before the pod ran."""
        if address not in self.addresses:
            return False
        if address not in self.own or self.started is None or when is None:
            return True
        return when.timestamp() >= self.started


def _str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


def _networks(values: Iterable[Any]) -> list[_Net]:
    out: list[_Net] = []
    for value in values:
        if _str(value):
            try:
                out.append(ipaddress.ip_network(value.strip(), strict=False))
            except ValueError:
                continue
    return out


def _node_subnets(annotations: Any) -> list[_Net]:
    """The default network's pod subnets OVN-Kubernetes annotated a node with; none when the annotation does not read
    whole (a key given twice included: it is refused, never one copy taken)."""
    raw = annotations.get(NODE_SUBNETS) if isinstance(annotations, dict) else None
    if not isinstance(raw, str):
        return []
    try:
        parsed = loads_bounded(raw, object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        return []
    found = parsed.get("default") if isinstance(parsed, dict) else None
    return _networks(found if isinstance(found, list) else [found])


def _nodes(nodes: Iterable[Any]) -> _NodeFacts:
    """Node name -> (its pod CIDRs, its addresses), from Nodes the input holds; None for a name given twice, which is
    two answers to one question."""
    out: _NodeFacts = {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        name = _get(node, "metadata", "name")
        if not isinstance(name, str) or not name:
            continue
        if name in out:
            out[name] = None
            continue
        nets = _networks([_get(node, "spec", "podCIDR"), *_list(_get(node, "spec", "podCIDRs"))])
        if not nets:
            nets = _node_subnets(_get(node, "metadata", "annotations"))
        addresses = {
            _address(a["address"])
            for a in _list(_get(node, "status", "addresses"))
            if isinstance(a, dict) and _str(a.get("address")) and _ip(a["address"]) is not None
        }
        out[name] = (nets, addresses)
    return out


def _status_writers(log: Log | None) -> dict[tuple[str, str], set[str]]:
    """(namespace, pod) -> who wrote its `pods/status`, from the whole log: a status forged before the input was
    collected is the status the input holds. A refused write changed nothing."""
    out: dict[tuple[str, str], set[str]] = {}
    for e in log.events if log is not None else ():
        if e.group or e.resource != "pods" or e.sub != "status" or e.verb not in {"update", "patch"} or e.refused:
            continue
        who = e.user if e.authenticated in {"", e.user} else f"{e.authenticated} (as {e.user})"
        out.setdefault((e.ns, e.name), set()).add(who)
    return out


def _ips(status: dict[str, Any], one: str, many: str) -> tuple[list[str], str]:
    """(the addresses `status.<many>` lists, else `status.<one>` alone; why the two disagree, "" when they do not).
    The kubelet writes ``one`` as the first of ``many``."""
    listed = [_address(x["ip"]) for x in _list(status.get(many)) if isinstance(x, dict) and _str(x.get("ip"))]
    first = status.get(one)
    if not isinstance(first, str) or not first.strip():
        return listed, ""
    if listed and _address(first) != listed[0]:
        return listed, f"status.{one} {first} is not the first of status.{many}, as the kubelet writes them"
    return listed or [_address(first)], ""


def _same_family(ip: str, among: Iterable[Any]) -> list[Any]:
    found = _ip(ip)
    if found is None:
        return []
    return [n for n in among if n.version == found.version]


def _doubt(
    pod: dict[str, Any],
    status: dict[str, Any],
    nodes: _NodeFacts,
    endpoints: dict[tuple[str, str], set[str]],
    writers: dict[tuple[str, str], set[str]],
) -> tuple[str, bool]:
    """(why the pod's exported addresses are not taken as its own -- "" when nothing contradicts them, whether
    anything corroborated its pod IPs) (G542). Its status is written through `pods/status`, so whoever may patch that
    may write the address a stolen token is used from into the export."""
    ns, name = _ns(pod), _name(pod)
    node = _text(_get(pod, "spec", "nodeName"))
    kubelet = f"system:node:{node}" if node else ""
    others = sorted(writers.get((ns, name), set()) - {kubelet})
    if others:
        more = " and others" if len(others) > 3 else ""
        return (
            f"its status was written through pods/status by {', '.join(others[:3])}{more}, not by its node's "
            "kubelet, so the addresses in it may be anybody's",
            False,
        )
    pod_ips, why = _ips(status, "podIP", "podIPs")
    if why:
        return why, False
    host_ips, why = _ips(status, "hostIP", "hostIPs")
    if why:
        return why, False
    host_network = _get(pod, "spec", "hostNetwork") is True
    checked = False
    facts = nodes.get(node, ()) if node else ()
    if facts is None:
        return f"the input holds two Nodes named {node}, so its addresses cannot be checked against one", False
    if facts:
        nets, node_ips = facts
        if node_ips:
            checked = host_network and bool(pod_ips)
            for ip in host_ips:
                if ip not in node_ips:
                    return f"its host IP {ip} is not one of node {node}'s status.addresses", False
            for ip in pod_ips if host_network else ():
                if ip not in node_ips:
                    return f"it runs with hostNetwork and its pod IP {ip} is not one of node {node}'s addresses", False
        for ip in () if host_network else pod_ips:
            same = _same_family(ip, nets)
            if same:
                checked = True
                address = _ip(ip)
                if not any(address in n for n in same):
                    cidrs = ", ".join(str(n) for n in same[:3])
                    return f"its pod IP {ip} is outside node {node}'s pod CIDR ({cidrs})", False
    if host_network:
        for ip in pod_ips:
            if host_ips and ip not in host_ips:
                return f"it runs with hostNetwork and its pod IP {ip} is not its host IP", False
        return "", checked
    seen = {_address(a) for a in endpoints.get((ns, name), set())}
    for ip in pod_ips:
        same = sorted(a for a in seen if _same_family(ip, [_ip(a)] if _ip(a) is not None else []))
        if same:
            checked = True
            if ip not in seen:
                return (
                    f"Hubble saw pod {name} use {', '.join(same[:3])}, never its exported pod IP {ip} (or saw an "
                    "earlier pod of the name)",
                    False,
                )
    return "", checked


def _host_addresses(status: dict[str, Any]) -> set[str]:
    """The node's addresses a Pod's status gives: a pod on the host network has them as its pod IPs too."""
    found = {status.get("hostIP")} | {x.get("ip") for x in _list(status.get("hostIPs")) if isinstance(x, dict)}
    return {_address(a) for a in found if isinstance(a, str) and a.strip()}


def _sees_sources(log: Log, known: dict[tuple[str, str], _Placed]) -> bool:
    """Whether some request in the log came from an address the input places, at a time it was that pod's or node's
    (G557): a node's address any time, a pod's own only from when it started. Otherwise something between the pods
    and the API server hides where requests come from, or the address was another pod's then."""
    for found in known.values():
        if found.doubt:
            continue
        for a in found.addresses & log.sources:
            last = log.last_from.get(a)
            if a not in found.own or found.started is None or last is None or last >= found.started:
                return True
    return False


def _pod_addresses(
    w: _Workloads,
    nodes: Iterable[Any] = (),
    endpoints: dict[tuple[str, str], set[str]] | None = None,
    log: Log | None = None,
) -> dict[tuple[str, str], _Placed]:
    """(namespace, pod) -> its UID, the addresses that are the pod or its node, and whether the rest of the input
    contradicts or corroborates them (G542), from Pods the input holds with a status: a cluster export's, never a
    manifest from git."""
    out: dict[tuple[str, str], _Placed] = {}
    known_nodes = _nodes(nodes)
    writers = _status_writers(log)
    for _, site in w.sites:
        pod = site.obj
        if pod.get("kind") != "Pod":
            continue
        status = pod.get("status")
        if not isinstance(status, dict):
            continue
        found = {status.get("podIP"), status.get("hostIP")}
        for many in ("podIPs", "hostIPs"):
            found |= {x.get("ip") for x in _list(status.get(many)) if isinstance(x, dict)}
        addresses = {_address(a) for a in found if isinstance(a, str) and a.strip()}
        if addresses:
            doubt, checked = _doubt(pod, status, known_nodes, endpoints or {}, writers)
            mine = {status.get("podIP")} | {x.get("ip") for x in _list(status.get("podIPs")) if isinstance(x, dict)}
            own = frozenset(_address(a) for a in mine if isinstance(a, str) and a.strip())
            began = _text(status.get("startTime"))
            started = _time(began)
            out[(_ns(pod), _name(pod))] = _Placed(
                _text(_get(pod, "metadata", "uid")),
                addresses,
                doubt,
                checked,
                own - _host_addresses(status),
                started.timestamp() if started is not None else None,
                began if started is not None else "",
            )
    return out


@dataclass
class _Uncompared:
    """Requests made with the bound token of a pod the input holds no status for (G509): nothing says where that pod
    is, so where its token was used cannot be compared."""

    requests: int = 0
    sources: set[str] = field(default_factory=set)
    why: str = "the input holds no status for that pod (export the Pods with their status)"


def _token_away(
    log: Log,
    w: _Workloads,
    nodes: Iterable[Any] = (),
    endpoints: dict[tuple[str, str], set[str]] | None = None,
) -> tuple[list[tuple[Event, str, str]], int, int, dict[tuple[str, str], _Uncompared], list[tuple[str, str]]]:
    """Requests made with a pod's bound token from an address that is neither the pod's nor its node's (G487):
    (event, namespace, pod) for each, how many requests were compared, how many named an earlier pod of the name.

    Every request counts, refused or not, and whenever it was made: a refused request still presented the token, and
    a token taken before the review stays valid after it. Nothing is compared unless at least one request in the log
    came from its own pod's address or node's: otherwise something between the pods and the API server (a load
    balancer, NAT) hides where requests come from, and every request would read as one from elsewhere.

    The fourth answer is each pod whose token was used and that the input holds no status for (G509): one compared
    pod used to vouch for every other, and a log read without exported Pods compared nothing and said so only in a
    note, while the verdict stayed contained (Fable lead round 4, FP-2).

    A pod whose exported addresses the rest of the input contradicts is not compared either (G542): its status is
    written through `pods/status`, and a forged one would make a stolen token's address the pod's own. The fifth
    answer is each compared pod nothing but its own status placed (no Node, no Hubble flow)."""
    known = _pod_addresses(w, nodes, endpoints, log)
    uncompared: dict[tuple[str, str], _Uncompared] = {}
    unchecked: set[tuple[str, str]] = set()
    candidates: list[tuple[Event, str, str, bool]] = []
    other_uid = 0

    def unplaced(ns: str, pod: str, source: str, why: str) -> None:
        seen = uncompared.setdefault((ns, pod), _Uncompared(why=why))
        seen.requests += 1
        if source:
            seen.sources.add(source)

    for e in log.events:
        account, pod, token_uid = e.token
        if not pod:
            continue
        ns = account.removeprefix("system:serviceaccount:").partition(":")[0]
        if not e.source:
            unplaced(ns, pod, "", "the log does not say where the request came from")  # rt18 H2
            continue
        if (ns, pod) not in known:
            unplaced(ns, pod, e.source, _Uncompared.why)
            continue
        found = known[(ns, pod)]
        uid, addresses = found.uid, found.addresses
        if uid and token_uid and uid != token_uid:
            other_uid += 1
            # An earlier pod of the name, whose addresses the input does not hold: not compared (rt18 M1).
            unplaced(
                ns,
                pod,
                e.source,
                "the token is an earlier pod's of that name (another UID), whose address the input does not hold",
            )
            continue
        if found.doubt:
            unplaced(ns, pod, e.source, f"what the input says about its address does not agree: {found.doubt}")
            continue
        if not found.checked:
            unchecked.add((ns, pod))
        candidates.append((e, ns, pod, e.source in addresses))
    # A request by anybody from an address the input places -- a pod's, the thief's own pod's (rt4 F1), a kubelet's
    # from its node -- shows that the log sees where requests come from.
    if not candidates or not _sees_sources(log, known):
        # Nothing could be compared: every request with a pod's token is one nobody placed (G509).
        hidden = (
            "no request in the log came from a pod's own address or node's, so something between the pods and the "
            "API server (a load balancer, NAT) hides where requests come from"
        )
        for e, ns, pod, _home in candidates:
            seen = uncompared.setdefault((ns, pod), _Uncompared(why=hidden))
            seen.requests += 1
            seen.sources.add(e.source)
        return [], 0, other_uid, uncompared, []
    # G558 (Grok, 19 Dec, A3 narrowed): a node's address is home for a pod's token because a CNI that masquerades pod
    # traffic makes the pod's requests come from it. Where the same pod's token reached the API server from the
    # pod's own address once it had started, its traffic is not masqueraded: a request from the node is from
    # something on the node holding the pod's token, not the pod.
    direct = {
        (ns, pod)
        for e, ns, pod, home in candidates
        if home and e.source in known[(ns, pod)].own and known[(ns, pod)].theirs(e.source, e.when)
    }
    away = [
        (e, ns, pod)
        for e, ns, pod, home in candidates
        if not home or ((ns, pod) in direct and e.source not in known[(ns, pod)].own)
    ]
    return away, len(candidates), other_uid, uncompared, sorted(unchecked)


@dataclass
class _Unbound:
    """Requests made with a reviewed account's token that names no pod, from an address no pod of it is at (G549)."""

    why: str
    requests: int = 0
    sources: set[str] = field(default_factory=set)
    first: str = ""


def _unbound_away(log: Log, w: _Workloads, known: dict[tuple[str, str], _Placed]) -> dict[str, _Unbound]:
    """Account -> its requests with a token bound to no pod, made from an address that is no pod's running as it nor
    their node's, for each account a reviewed workload runs as (Fable FP-4, G549). A pod-bound token is compared with
    its own pod (G487); this token carries only the account, so every placed pod of the account is its home. Where no
    pod of the account is placed, or the log hides where requests come from, nothing places the request, and it is
    listed for the same reason."""
    hidden = not _sees_sources(log, known)
    homes: dict[tuple[str, str], list[tuple[str, _Placed]]] = {}
    for (ns, pod), found in known.items():
        spec = (w._pods.get((ns, pod)) or {}).get("spec")
        if found.doubt or not isinstance(spec, dict):
            continue
        sa = str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")
        homes.setdefault((ns, sa), []).append((pod, found))
    out: dict[str, _Unbound] = {}
    for e in log.events:
        if not e.unbound:
            continue
        ns, _, sa = e.unbound.removeprefix("system:serviceaccount:").partition(":")
        if (ns, sa) not in w.by_account:
            continue
        home = homes.get((ns, sa), [])
        later = [(pod, p) for pod, p in home if e.source in p.addresses and not p.theirs(e.source, e.when)]
        if not e.source:
            why = "the log does not say where the request came from"
        elif not home:
            why = (
                "the input holds no Pod running as it with a status (a cluster export's), so no address to compare with"
            )
        elif hidden:
            why = (
                "no request in the log came from a pod's own address or node's: something between the pods and the API "
                "server (a load balancer, NAT) hides where requests come from"
            )
        elif any(p.theirs(e.source, e.when) for _, p in home):
            continue
        elif later:
            pod, p = later[0]
            why = (
                f"the pod of the account at that address ({ns}/{pod}) started at {p.started_at}, after the request: "
                "the address was another pod's then (G557)"
            )
        else:
            why = "it is no address of a pod running as the account, nor of their nodes"
        seen = out.setdefault(e.unbound, _Unbound(why=why))
        seen.requests += 1
        seen.first = seen.first or e.at
        if e.source:
            seen.sources.add(e.source)
    return out


def _token_use(
    compared: int,
    other_uid: int,
    w: _Workloads,
    uncompared: dict[tuple[str, str], _Uncompared] | None = None,
    unchecked: list[tuple[str, str]] | None = None,
    unbound: dict[str, _Unbound] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {"compared": compared, "earlierPod": other_uid}
    listed_unbound = [
        {
            "account": account,
            "requests": u.requests,
            "first": u.first,
            "sources": sorted(u.sources)[:3],
            "sourcesWithheld": max(0, len(u.sources) - 3),
            "why": u.why,
        }
        for account, u in sorted((unbound or {}).items())
    ]
    out["unbound"] = listed_unbound[:MAX_LISTED]
    out["unboundWithheld"] = max(0, len(listed_unbound) - MAX_LISTED)
    shown = [f"{ns}/{pod}" for ns, pod in unchecked or []]
    out["addressesUnchecked"] = shown[:MAX_LISTED]
    out["addressesUncheckedWithheld"] = max(0, len(shown) - MAX_LISTED)
    if shown:
        out["addressesNote"] = (
            "these pods' addresses come from their own status alone: no exported Node or Hubble flow agreed with "
            "them, and a status written through pods/status can carry any address (export the Nodes, G542)"
        )
    listed = [
        {
            "pod": f"{ns}/{pod}",
            "requests": u.requests,
            "sources": sorted(u.sources)[:3],
            "sourcesWithheld": max(0, len(u.sources) - 3),
            "workloads": w.of_pod(ns, pod),
            "why": u.why,
        }
        # A reviewed workload's pod first: kube-system's pods must not push it past the cap (rt18 L2).
        for (ns, pod), u in sorted((uncompared or {}).items(), key=lambda kv: (not w.of_pod(*kv[0]), kv[0]))
    ]
    out["uncompared"] = listed[:MAX_LISTED]
    out["uncomparedWithheld"] = max(0, len(listed) - MAX_LISTED)
    if compared:
        out["sameNode"] = "a pod's node counts as its own, so the token used from the same node is not told apart"
    if not compared:
        out["notCompared"] = (
            "the input holds no Pod with its status (a cluster export's), so no address to compare with"
            if not _pod_addresses(w)
            else "no request in the log came from its own pod's address or node's: something between the pods and "
            "the API server (a load balancer, NAT) hides where requests come from. Even when compared, a pod's node "
            "counts as its own, so the token used from the same node is not told apart"
        )
    return out


#: The workload kinds each controller makes pods for: a pod it created before it had a name is one of theirs.
_POD_MAKERS: dict[str, frozenset[str]] = {
    "system:serviceaccount:kube-system:replicaset-controller": frozenset({"Deployment", "ReplicaSet"}),
    "system:serviceaccount:kube-system:replication-controller": frozenset(
        {"ReplicationController", "DeploymentConfig"}
    ),
    "system:serviceaccount:kube-system:daemon-set-controller": frozenset({"DaemonSet"}),
    "system:serviceaccount:kube-system:job-controller": frozenset({"Job", "CronJob"}),
    "system:serviceaccount:kube-system:statefulset-controller": frozenset({"StatefulSet"}),
}


def _pod_admitted(e: Event, w: _Workloads) -> tuple[list[str], str]:
    """(the reviewed workloads a pod admission annotated may be, and the state its violation puts on their RC-1).

    Pod Security judges a pod after mutation, so a violation on one is the pod that runs (rt12). Only a pod is read:
    a workload's own template is judged before mutation, on every write including its controller's, and says no more
    than the reviewed manifest already does (rt12 F1). A pod with its name, created by the cluster's own controller
    or the very Pod reviewed, holds; one any other account created only takes the verdict away, as a name proves
    nothing about whose pod it is (rt12 F7). A pod admitted before it had a name -- every ReplicaSet, DaemonSet and
    Job pod, since the audit record is written before the name is generated -- is one of the workloads in its
    namespace that its creator makes pods for, and each is undetermined (rt12 F2)."""
    if (
        e.resource != "pods"
        or e.group
        or e.sub not in {"", "ephemeralcontainers"}
        or e.verb
        not in {
            "create",
            "update",
            "patch",
        }
    ):
        return [], ""
    if e.name:
        exact = list(w.by_kind_ns_name.get(("Pod", e.ns, e.name), []))
        mine = w.of_pod(e.ns, e.name)
        sure = bool(exact) or (e.user in _CONTROLLERS and e.authenticated == e.user)
        return mine, "holds" if sure and mine else "undetermined"
    kinds = _POD_MAKERS.get(e.user, frozenset())
    candidates = [
        ref for ref, s in w.by_ns.get(e.ns, []) if (s.obj.get("kind") in kinds if kinds else s.obj.get("kind") != "Pod")
    ]
    return candidates, "undetermined"


def judge(
    log: Log,
    sites: list[tuple[str, _Site]],
    inv: Inventory,
    tokenless: set[str],
    *,
    input_digest: str,
    nodes: Iterable[Any] = (),
    endpoints: dict[tuple[str, str], set[str]] | None = None,
    docs: Iterable[Any] = (),
) -> tuple[dict[str, dict[str, list[Edge]]], dict[str, Any]]:
    """(workload -> objective -> edges the log adds, the report's `runtime` section). ``tokenless``: the workloads the
    static reading says hold no token. ``docs``: every document of the input, for the sensors it identifies (G544)."""
    from kube_noob.containment import tamper as tamper_module

    docs = list(docs)
    tampered = tamper_module.read(log.events, docs)
    w = _Workloads(sites)
    bindings = {(str(b.get("kind")), _ns(b), _name(b)) for b in inv.of("RoleBinding", "ClusterRoleBinding")}
    cluster_bindings = {(k, n) for k, _, n in bindings}
    edges: dict[str, dict[str, list[Edge]]] = {}
    changed: list[dict[str, str]] = []
    entered: list[dict[str, str]] = []
    unmatched: set[str] = set()
    refused = 0
    kubelet: list[dict[str, str]] = []
    admitted: list[dict[str, str]] = []
    unplaced: set[str] = set()

    added: set[tuple[str, str, str]] = set()

    def add(ref: str, oids: tuple[str, ...], relation: str, dst: str, at: str, state: str = "undetermined") -> None:
        if (ref, relation, dst) in added:
            return
        added.add((ref, relation, dst))
        e = Edge(f"workload:{ref}", dst, relation, state, Source("export", input_digest, at), BASIS)
        for oid in oids:
            edges.setdefault(ref, {}).setdefault(oid, []).append(e)

    nodes = list(nodes)
    away, compared, other_uid, uncompared, unchecked = _token_away(log, w, nodes, endpoints)
    placed = _pod_addresses(w, nodes, endpoints, log)
    for e, ns, pod in away:
        at = placed.get((ns, pod))
        for ref in w.of_pod(ns, pod):
            if at is not None and e.source in at.addresses:
                own = ", ".join(sorted(at.own)[:2])
                dst = (
                    f"running:its token was used from {e.source}, pod {pod}'s node's address, while its own requests "
                    f"reached the API server from its pod address ({own}): this pod's traffic is not masqueraded, so "
                    "the request from the node came from something on the node holding its token (G558)"
                )
            else:
                dst = f"running:its token was used from {e.source}, which is neither pod {pod}'s address nor its node's"
            add(ref, ("RC-2",), "can", dst, f"audit event {e.at or '(no time)'}")
    for (ns, pod), u in sorted(uncompared.items()):
        # Where the token was used cannot be told: the review holds no status for the pod (G509). Its own workload
        # is undetermined on RC-2; a pod no reviewed workload owns is listed and changes nothing here.
        sources = ", ".join(sorted(u.sources)[:3]) + (f" and {len(u.sources) - 3} more" if len(u.sources) > 3 else "")
        for ref in w.of_pod(ns, pod):
            dst = (
                f"running:pod {pod}'s token was used in {u.requests} request(s) from {sources}, and whether that is "
                f"the pod's own address cannot be told: {u.why}"
            )
            add(ref, ("RC-2",), "can", dst, "audit log")
    # A reviewed account's token that names no pod, used where no pod of the account is (Fable FP-4, G549): it holds
    # every right the workload's pods hold, so where it was used decides RC-2 as a pod's own token does. It is not
    # proven taken from the pod (it may have been minted for something else), so undetermined, not not contained.
    unbound = _unbound_away(log, w, placed)
    for account, away_ in unbound.items():
        ns, _, sa = account.removeprefix("system:serviceaccount:").partition(":")
        where = ", ".join(sorted(away_.sources)[:3])
        if len(away_.sources) > 3:
            where += f" and {len(away_.sources) - 3} more"
        for ref in w.by_account.get((ns, sa), []):
            dst = (
                f"running:service account {sa}'s token, bound to no pod, was used in {away_.requests} request(s) "
                f"from {where or '(no address)'}: {away_.why}"
            )
            add(ref, ("RC-2",), "can", dst, f"audit event {away_.first or '(no time)'}")
    # A write the log dates before the collection, which the input does not show: the review read a cluster that was
    # not there at `--collected-at` (Fable FP-3, G548).
    for e, why in _unheld(log, _held(docs)):
        touched = _touches(e, w)
        if not touched:
            continue
        collected = _shown(log.since.timestamp()) if log.since is not None else "(not given)"
        how = f"before the input was collected at {collected}, and {why}"
        changed.append(_entry(e, how=how))
        for ref, oids in touched.items():
            dst = f"changed:{e.what} ({e.verb} by {e.user} at {e.at}), {how}"
            add(ref, oids, "writable-by", dst, f"audit event {e.at or '(no time)'}")
    for e in log.events:
        if not _after(log, e):
            continue
        where = f"audit event {e.at or '(no time)'}"
        inside = _entering(e)
        if (
            (e.psa_violation or e.psa_exempt or e.vap_failed)
            and not e.refused
            and e.verb in {"create", "update", "patch"}
            and e.ns in w.namespaces
        ):
            # Admission let it through and said what it saw (G498). Every such object in a reviewed namespace is
            # listed. Only a pod's Pod Security violation lands on a verdict: an exemption, an error and an audit-only
            # policy say what was not checked, and nothing the containment reading rests on (rt12 F3, F4, F6).
            notes = []
            if e.psa_violation:
                notes.append(f"would violate Pod Security: {e.psa_violation[:300]}")
            if e.psa_exempt:
                notes.append(f"was not checked by Pod Security ({e.psa_exempt[:80]})")
            if e.vap_failed:
                notes.append("failed ValidatingAdmissionPolicy " + ", ".join(sorted(set(e.vap_failed))[:5]))
            how = "; ".join(notes)
            admitted.append(_entry(e, how=how))
            mine, state = _pod_admitted(e, w) if e.psa_violation else ([], "")
            if not e.name and e.resource == "pods" and e.psa_violation:
                unplaced.add(e.ns)
            for ref in mine:
                who = e.what if e.name else f"a pod {e.user} created in {e.ns} before it had a name"
                dst = f"running:{who} was admitted at {e.at} and {how}"
                add(ref, ("RC-1",), "can", dst, where, state)
        touched = {} if inside or e.verb not in _WRITES else _touches(e, w)
        reached = None if inside or e.refused else _reached(e)
        if reached:
            node, what = reached
            kubelet.append(_entry(e, node=node, how=what))
            for ref in _on_node(w, node):
                add(ref, ("RC-1",), "can", f"running:{e.user} {what} on node {node} at {e.at}", where)
        if e.authenticated.startswith("system:serviceaccount:") and e.authenticated != e.user and not e.refused:
            # The API server logs whom a request acted as only once the impersonation was allowed (rt4 F2): the
            # account holds that right, whether or not the input grants it, and whoever it became is outside the review.
            ans, _, aname = e.authenticated.removeprefix("system:serviceaccount:").partition(":")
            for ref in w.by_account.get((ans, aname), []):
                add(ref, ("RC-2",), "can", f"running:{e.authenticated} impersonated {e.user} at {e.at}", where)
        for ref in w.by_account.get((e.ns, e.name), []) if _minted(e) else []:
            dst = f"running:a token for serviceaccount {e.ns}/{e.name} was minted for {e.user} at {e.at}"
            add(ref, ("RC-2",), "can", dst, where)
        if inside:
            if e.refused:
                refused += 1
                continue
            ns, pod = inside
            how = _how(e)
            entered.append(_entry(e, pod=f"{ns}/{pod}", how=how))
            owners = w.of_pod(ns, pod)
            if not owners:
                unmatched.add(f"{ns}/{pod}")
                # Somebody was inside a pod of a namespace the review read, and the review did not hold that pod.
                for ref, _site in w.by_ns.get(ns, []):
                    add(
                        ref,
                        ("RC-4",),
                        "reaches",
                        f"running:a pod the input does not hold, {ns}/{pod}, was entered",
                        where,
                    )
            for ref in owners:
                add(ref, ("RC-1",), "can", f"running:{e.user} {how}: pod {pod} at {e.at}", where)
        elif touched and e.refused:
            refused += 1
        elif touched:
            changed.append(_entry(e))
            for ref, oids in touched.items():
                dst = f"changed:{e.what} ({e.verb} by {e.user} at {e.at}), after this review"
                add(ref, oids, "writable-by", dst, where)
        # The API server authenticates before it authorizes: a refused request still presented the pod's token, so it
        # contradicts a static reading that the pod holds none (fable1).
        account, pod, _ = e.token
        if pod:
            tns, _, tname = account.removeprefix("system:serviceaccount:").partition(":")
            for ref in w.of_pod(tns, pod):
                if ref in tokenless and ref in w.by_account.get((tns, tname), []):
                    # The same path the static reading calls absent: two readings that disagree are a contradiction,
                    # on every objective that token's rights reach -- escalation, a new identity, a guardrail write.
                    # RC-2 alone left RC-3 and RC-5 contained on the static reading (rt32 H1b).
                    add(ref, ("RC-2", "RC-3", "RC-5"), "holds-token", "serviceaccount-token:any", where)
        if not e.user.startswith("system:serviceaccount:") or e.refused:
            continue
        ns, _, account = e.user.removeprefix("system:serviceaccount:").partition(":")
        mine = w.by_account.get((ns, account), [])
        found = _BINDING.match(e.reason)
        if mine and found:
            kind, full = found.groups()
            name, _, bns = full.partition("/")
            held = (kind, bns, name) in bindings if kind == "RoleBinding" else (kind, name) in cluster_bindings
            if not held and name not in _DEFAULT_BINDINGS:
                for ref in mine:
                    dst = f"capability:{e.verb} {e.resource} under {kind} {full}, which the input does not hold"
                    add(ref, ("RC-2", "RC-3", "RC-5"), "can", dst, where)
    for by_objective in edges.values():
        for oid, found_edges in by_objective.items():
            unique = {e.id: e for e in found_edges}
            by_objective[oid] = [unique[k] for k in sorted(unique)]

    def shown(when: datetime | None) -> str | None:
        return when.astimezone(UTC).isoformat() if when is not None else None

    return edges, {
        "events": log.total,
        "unread": log.unread,
        "duplicated": log.duplicated,
        "from": shown(log.first),
        "to": shown(log.last),
        "collectedAt": shown(log.since),
        "digest": log.digest,
        "changed": changed[:MAX_LISTED],
        "changedWithheld": max(0, len(changed) - MAX_LISTED),
        "entered": entered[:MAX_LISTED],
        "enteredWithheld": max(0, len(entered) - MAX_LISTED),
        "unmatched": sorted(unmatched)[:MAX_LISTED],
        "refused": refused,
        "admitted": admitted[:MAX_LISTED],
        "admittedWithheld": max(0, len(admitted) - MAX_LISTED),
        # Pods admitted with a violation, an exemption or a failed policy before they had a name, in a namespace the
        # review read: no workload can be named, so they change no verdict, and are said to exist.
        "admittedUnplaced": sorted(unplaced)[:MAX_LISTED],
        "kubelet": kubelet[:MAX_LISTED],
        "kubeletWithheld": max(0, len(kubelet) - MAX_LISTED),
        "tokenAway": [_entry(e, pod=f"{ns}/{pod}", **{"from": e.source}) for e, ns, pod in away[:MAX_LISTED]],
        "tokenAwayWithheld": max(0, len(away) - MAX_LISTED),
        "tokenUse": _token_use(compared, other_uid, w, uncompared, unchecked, unbound),
        # G544: a change to what a sensor or the audit log runs from is its own reason, never an edge.
        "reasons": [*log.reasons, *(t.reason for t in tampered[:MAX_LISTED])],
        "tamper": [t.as_dict() for t in tampered[:MAX_LISTED]],
        "tamperWithheld": max(0, len(tampered) - MAX_LISTED),
        "tamperBySource": tamper_module.by_source(tampered),
        "policy": (
            {"given": True, "unwritten": len(log.blind)}
            if log.blind is not None
            else {
                "given": False,
                "note": "the audit policy was not given: a policy that writes no exec leaves the same quiet log as a "
                "cluster where nobody ran one (--audit-policy)",
            }
        ),
        "note": NOTE,
    }
