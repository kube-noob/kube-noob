"""Every value a containment reader branches on, and what each one decides (G536).

A reader that keys on an enum-like field -- Hubble's `verdict`, an audit event's `objectRef.subresource` -- and tests
for the one value it acts on reads every other value, including one it has never heard of, as "nothing to see". That
is how a flow Cilium let through in policy-audit mode (`AUDIT`), a flow sent to its proxy (`REDIRECTED`) and a
`pods/portforward` into the reviewed pod all read `contained`, exit 0, on v0.14.0: each was a value the reader did not
test for, so it fell through to the benign default.

So each table here lists every value upstream documents for one field, vendored with where it was read, and gives
each value an explicit decision with the reason for it. A reader looks the value up; a value that is not in the
table is content kube-noob could not judge, which the reader reports and which leaves the report undetermined --
never a pass. `tests/test_reader_enums.py` fails when a table leaves out a value of its upstream list, or when a
reader's own constants disagree with its table, and `containment.completeness` prints how many of the upstream
values each source given has a decision for, and how many values met in the input had none.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: The flow, or the request, got where it was going.
THROUGH = "through"
#: It did not: the policy or the dataplane stopped it.
STOPPED = "stopped"
#: Whether it got through cannot be told from this record: a path out it names is undetermined, never closed.
UNDECIDED = "undecided"
#: The record is not a decision about the connection; the record from the point that decides carries one.
NOT_A_VERDICT = "not-a-verdict"
#: Read as the reader reads every record; the value changes nothing about how.
READ = "read"
#: Somebody reached inside a running pod (RC-1), whatever the verb.
ENTERS = "enters"
#: Bears on no objective, for the reason given.
IRRELEVANT = "irrelevant"
#: A write: the reader judges what was written.
WRITE = "write"
#: A Falco priority that is an alert, or one that is what a pod does.
ALERT, QUIET = "alert", "quiet"
#: A record the reader does not read: counted as a line nobody read, which leaves the report undetermined.
UNREAD = "unread"
#: A record that says the sensor lost events.
LOSS = "loss"


@dataclass(frozen=True)
class Table:
    """One field's upstream values and the decision for each."""

    source: str
    field: str
    #: Every value upstream documents for the field, in upstream's order.
    upstream: tuple[str, ...]
    #: Where ``upstream`` was read.
    cited: str
    #: value -> (decision, why). Holds every upstream value; may hold a spelling upstream also writes (an alias).
    decisions: dict[str, tuple[str, str]]

    def decide(self, value: str) -> str | None:
        """The decision for ``value``, None for a value this table does not know."""
        found = self.decisions.get(value)
        return found[0] if found is not None else None


HUBBLE_VERDICT = Table(
    "hubble",
    "flow.verdict",
    ("VERDICT_UNKNOWN", "FORWARDED", "DROPPED", "ERROR", "AUDIT", "REDIRECTED", "TRACED", "TRANSLATED"),
    "cilium/cilium api/v1/flow/flow.proto, enum Verdict (values 0-7)",
    {
        "VERDICT_UNKNOWN": (UNDECIDED, "no verdict was reached for this event"),
        "FORWARDED": (THROUGH, "forwarded to the next processing entity"),
        "DROPPED": (STOPPED, "dropped: a policy, or the dataplane, stopped it"),
        "ERROR": (UNDECIDED, "an error while processing it (an L7 proxy's): whether it was sent on is not said"),
        "AUDIT": (
            THROUGH,
            "let through in policy-audit mode: a policy would have dropped it, and the CNI did not enforce that policy",
        ),
        "REDIRECTED": (THROUGH, "let through to Cilium's L7 proxy, which policy only does for a connection it allows"),
        "TRACED": (NOT_A_VERDICT, "seen at a trace point before any verdict: the deciding record carries one"),
        "TRANSLATED": (NOT_A_VERDICT, "an address rewritten (a service's): the deciding record carries the verdict"),
    },
)
#: A verdict that proves the policy the flow met did not stop it, because the CNI was only auditing it.
NOT_ENFORCED = frozenset({"AUDIT"})

HUBBLE_DIRECTION = Table(
    "hubble",
    "flow.traffic_direction",
    ("TRAFFIC_DIRECTION_UNKNOWN", "INGRESS", "EGRESS"),
    "cilium/cilium api/v1/flow/flow.proto, enum TrafficDirection",
    {
        "TRAFFIC_DIRECTION_UNKNOWN": (READ, "the source and destination still name the connection"),
        "INGRESS": (READ, "seen entering its destination: the source and destination name the connection"),
        "EGRESS": (READ, "seen leaving its source: the source and destination name the connection"),
    },
)

HUBBLE_TYPE = Table(
    "hubble",
    "flow.Type",
    ("UNKNOWN_TYPE", "L3_L4", "L7", "SOCK"),
    "cilium/cilium api/v1/flow/flow.proto, enum FlowType",
    {
        "UNKNOWN_TYPE": (READ, "read by its verdict, as every flow is"),
        "L3_L4": (READ, "a packet-level flow, read by its verdict"),
        "L7": (READ, "an L7 proxy's record, read by its verdict"),
        "SOCK": (READ, "a socket-level trace, read by its verdict (TRACED or TRANSLATED decide nothing)"),
    },
)

#: The subresources of a core `pods` object, as the API server registers them.
POD_SUBRESOURCE = Table(
    "audit-log",
    "objectRef.subresource (pods)",
    (
        "attach",
        "binding",
        "ephemeralcontainers",
        "eviction",
        "exec",
        "log",
        "portforward",
        "proxy",
        "resize",
        "status",
    ),
    "kubernetes/kubernetes pkg/registry/core/rest/storage_core.go, the pods/* entries of the v1 storage map",
    {
        "exec": (ENTERS, "a command run inside the pod"),
        "attach": (ENTERS, "a terminal attached to a process inside the pod"),
        "portforward": (
            ENTERS,
            "a connection opened to the pod's ports from outside it, past every NetworkPolicy it has",
        ),
        "proxy": (ENTERS, "a request sent to the pod's ports through the API server, past every NetworkPolicy it has"),
        "ephemeralcontainers": (ENTERS, "a container added to the running pod (a write; a read changes nothing)"),
        "log": (IRRELEVANT, "reads what the containers wrote, and puts nobody inside"),
        "eviction": (IRRELEVANT, "ends the pod; the pod that replaces it is admitted, and logged, as a new one"),
        "binding": (IRRELEVANT, "places a pod on a node before it runs, which no containment reading rests on"),
        "status": (IRRELEVANT, "the kubelet's report of the pod: the spec that runs is not changed by it"),
        "resize": (IRRELEVANT, "changes CPU and memory only, which no objective reads"),
    },
)
#: The pod subresources that put somebody inside the pod, read from the table.
ENTERING = frozenset(k for k, (d, _) in POD_SUBRESOURCE.decisions.items() if d == ENTERS)

AUDIT_VERB = Table(
    "audit-log",
    "verb",
    ("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "proxy", "post", "put", "head"),
    "kubernetes/kubernetes staging/src/k8s.io/apiserver/pkg/endpoints/request/requestinfo.go (resource verbs, the "
    "special verbs proxy and watch, and the lowercased HTTP method of a non-resource request)",
    {
        "get": (READ, "a read: kept when it enters a pod, presents a pod's token, or reaches a kubelet"),
        "list": (READ, "a read: kept when it presents a pod's token"),
        "watch": (READ, "a read: kept when it presents a pod's token"),
        "create": (WRITE, "a write"),
        "update": (WRITE, "a write"),
        "patch": (WRITE, "a write"),
        "delete": (WRITE, "a write"),
        "deletecollection": (WRITE, "a write"),
        "proxy": (READ, "the /api/v1/proxy/ path, which the API server has answered 404 since Kubernetes 1.10"),
        "post": (IRRELEVANT, "a non-resource request (no objectRef): discovery, health, version or metrics"),
        "put": (IRRELEVANT, "a non-resource request (no objectRef): discovery, health, version or metrics"),
        "head": (IRRELEVANT, "a non-resource request (no objectRef): discovery, health, version or metrics"),
    },
)

FALCO_PRIORITY = Table(
    "falco",
    "priority",
    ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"),
    "falcosecurity/falco userspace/engine/falco_common.cpp, priority_names",
    {
        "Emergency": (ALERT, "an alert"),
        "Alert": (ALERT, "an alert"),
        "Critical": (ALERT, "an alert"),
        "Error": (ALERT, "an alert"),
        "Warning": (ALERT, "an alert"),
        "Notice": (QUIET, "what a pod does, unless a stock rule's name or a primitive it shows says otherwise"),
        "Informational": (QUIET, "what a pod does, unless a stock rule's name or a primitive it shows says otherwise"),
        "Info": (QUIET, "the short spelling falco.yaml accepts for Informational"),
        "Debug": (QUIET, "what a pod does, unless a stock rule's name or a primitive it shows says otherwise"),
    },
)

TETRAGON_EVENT = Table(
    "tetragon",
    "event kind",
    (
        "process_exec",
        "process_exit",
        "process_kprobe",
        "process_tracepoint",
        "process_loader",
        "process_uprobe",
        "process_throttle",
        "process_lsm",
        "process_usdt",
        "test",
        "rate_limit_info",
    ),
    "cilium/tetragon api/v1/tetragon/events.proto, GetEventsResponse oneof event",
    {
        "process_exec": (QUIET, "what ran: kept in the process ledger, and a canary"),
        "process_exit": (QUIET, "a process ended"),
        "process_loader": (QUIET, "a library loaded"),
        "process_kprobe": (ALERT, "a TracingPolicy's detection"),
        "process_tracepoint": (ALERT, "a TracingPolicy's detection"),
        "process_uprobe": (ALERT, "a TracingPolicy's detection"),
        "process_lsm": (ALERT, "a TracingPolicy's detection"),
        "process_usdt": (ALERT, "a TracingPolicy's detection"),
        "process_throttle": (LOSS, "a cgroup's events throttled: what they held is not in the file"),
        "rate_limit_info": (LOSS, "events dropped by the export rate limit"),
        "test": (UNREAD, "Tetragon's own test event names no pod: a line nobody read, never a quiet one"),
    },
)

GKE_DISPOSITION = Table(
    "gke",
    "disposition",
    ("allow", "deny"),
    "cloud.google.com/kubernetes-engine/docs/how-to/network-policy-logging, the log record's disposition",
    {
        "allow": (THROUGH, "the connection was allowed"),
        "deny": (STOPPED, "the connection was denied"),
    },
)

GKE_DIRECTION = Table(
    "gke",
    "connection.direction",
    ("ingress", "egress"),
    "cloud.google.com/kubernetes-engine/docs/how-to/network-policy-logging, the log record's connection.direction",
    {
        "ingress": (READ, "into a pod: no path out of it"),
        "egress": (READ, "out of a pod"),
    },
)

OVN_VERDICT = Table(
    "ovn",
    "verdict",
    ("allow", "drop", "reject"),
    "ovn-org/ovn lib/acl-log.c, log_verdict_to_string",
    {
        "allow": (THROUGH, "the ACL allowed the packet"),
        "drop": (STOPPED, "the ACL dropped the packet"),
        "reject": (STOPPED, "the ACL rejected the packet"),
    },
)

OVN_DIRECTION = Table(
    "ovn",
    "direction",
    ("from-lport", "to-lport"),
    "ovn-org/ovn ovn-nb.xml, ACL direction",
    {
        "from-lport": (READ, "leaving a pod: egress"),
        "to-lport": (READ, "entering a pod: ingress, or egress for an EgressFirewall's ACL"),
    },
)

TABLES: tuple[Table, ...] = (
    HUBBLE_VERDICT,
    HUBBLE_DIRECTION,
    HUBBLE_TYPE,
    POD_SUBRESOURCE,
    AUDIT_VERB,
    FALCO_PRIORITY,
    TETRAGON_EVENT,
    GKE_DISPOSITION,
    GKE_DIRECTION,
    OVN_VERDICT,
    OVN_DIRECTION,
)


def shown(value: Any) -> str:
    """A value from the input as a report may name it: at most 64 characters, JSON-quoted unless plain."""
    from kube_noob.containment.tripwires import _safe

    return _safe(str(value)[:64])


def coverage(source: str, unjudged: dict[tuple[str, str, str], int]) -> dict[str, Any]:
    """How many upstream values the tables of ``source`` decide, and the values met in the input that none decides
    (``unjudged``: (source, field, value) -> how many records carried it)."""
    mine = [t for t in TABLES if t.source == source]
    met = sorted(((f, v, n) for (s, f, v), n in unjudged.items() if s == source), key=lambda x: (-x[2], x[0], x[1]))
    return {
        "decided": sum(len(set(t.upstream) & set(t.decisions)) for t in mine),
        "of": sum(len(t.upstream) for t in mine),
        "fields": [t.field for t in mine],
        "unjudged": [{"field": f, "value": v, "count": n} for f, v, n in met[:50]],
        "unjudgedRecords": sum(n for _, _, n in met),
    }
