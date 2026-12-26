"""Least-privilege NetworkPolicy from observed traffic (G529): `kube-noob posture netpol`.

Per reviewed workload, the paths its NetworkPolicies ALLOW are compared with the connections a flow source OBSERVED
(`hubble observe -o json`), in each direction:

- allowed and used: a rule's peer and port that a forwarded connection went through, and what else that rule allows;
- allowed, never seen: a rule's peer and port no forwarded connection went through -- claimed only over a window that
  was stated and witnessed; otherwise the same paths read "not observed in an unwitnessed window";
- observed and denied: a connection the dataplane dropped for policy;
- observed and unexplained: a forwarded connection no NetworkPolicy in the input allows, a policy drop of one they do
  allow, a peer no NetworkPolicy selector can name (a pod the input does not hold, ICMP, a node or another Cilium
  entity whatever ipBlock a rule has: Cilium matches one against those only under policy-cidr-match-mode), a verdict
  or a direction this reader does not know.

For a workload whose window was witnessed and whose every connection is explained, a NetworkPolicy that keeps exactly
the observed connections is proposed, as text for a file: peers by the observed workloads' own selector labels (and
their namespace's name), an address outside the cluster as its exact /32 or /128 (a managed API server is never
pinned), ports from the connections, the DNS the current policies allow kept whether it was seen or not, on UDP and
TCP, by named port too. Nothing is applied and no cluster is contacted.

What holds it up:

- A window is witnessed per workload by the flow source's own records, never by its silence, and only once the
  operator asserted the export unfiltered (--flows-unfiltered: recorded as an assertion, never as evidence, and
  overriding no check here): every line of every file was read as a Hubble record; every running pod of the workload
  is exported with its node and was created before the window started, and no flow names a pod of it the input does
  not hold; each such node shows a FORWARDED record in each direction at or before the start and at or after the end;
  no loss record from that node (or from a node the record does not name) reaches into the window, by its first-to-
  last span and its own time; each pod is itself the subject of at least one forwarded record from its own node; and
  the node's records do not all share what one `hubble observe` filter would give them (`_anchors`). Anything else,
  and nothing is tightened for that workload. The G513 canary witnesses a process sensor (Falco, Tetragon), not a flow
  source, and is not read here.
- A workload whose policies cannot be evaluated refuses the whole run (`ConfigError`, exit 2): an admin-tier policy
  with no CNI named, with one whose enforcement nobody documents, or in force; a Cilium, Calico or OpenShift egress
  policy that decides beside NetworkPolicy; a NetworkPolicy that cannot be read, or whose name, labels or port names
  are not plain Kubernetes ones; a selector over labels a controller adds; a Namespace the input does not hold.
- GKE and OVN-Kubernetes logs are not read: neither carries a loss record (GKE drops past 500 connections a second per
  node, OVN past 20 lines), so no window of theirs can be witnessed. A line of theirs is a line nobody read.
- What no file can show: a flow export filtered by several namespaces, pods or ports at once, by label or by identity,
  an agent that restarted inside the window without a loss record, a pod that ran on another node earlier in the
  window than its exported creation time says, a policy that is not in the input. The file's header says so.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import yaml

from kube_noob import attack_paths as ap
from kube_noob import limits, sanitize
from kube_noob.containment import canary, network, runtime, tripwires
from kube_noob.debug import netpol
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.sanitize import loads_bounded, unique_keys
from kube_noob.yamlio import Document

SCHEMA = "kube-noob/observed-policy v1"
MAX_LISTED = 50
#: The annotation prefix a proposed policy carries its provenance under.
ANNOTATION = "kube-noob.io/"
DIRECTIONS = ("egress", "ingress")
_ANSWER = "only its answer was seen, which may name the port of a Service and not of the pod"
_SIDE = {"egress": "to", "ingress": "from"}
_TYPE = {"egress": "Egress", "ingress": "Ingress"}
#: The protocols a NetworkPolicy port can name.
PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
#: Hubble's drop reasons that are a policy's decision; any other drop is the dataplane's own (a full map, a packet
#: it could not route) and says nothing about a policy.
POLICY_DROPS = frozenset({"POLICY_DENIED", "POLICY_DENY", "AUTH_REQUIRED"})
#: Hubble verdicts that are not a decision about a connection: a trace point, a socket translation.
_NOT_A_VERDICT = frozenset({"TRACED", "TRANSLATED"})
#: Policy kinds that decide beside NetworkPolicy and that this comparison does not read: cluster-wide, and per
#: namespace.
_CLUSTER_UNREAD = frozenset({"CiliumClusterwideNetworkPolicy", "GlobalNetworkPolicy"})
_NAMESPACE_UNREAD = frozenset({"CiliumNetworkPolicy", "EgressFirewall", "EgressNetworkPolicy"})
_ADMIN_KINDS = frozenset({netpol.ANP_KIND, netpol.BANP_KIND, "ClusterNetworkPolicy"})
_NS_NAME = "kubernetes.io/metadata.name"
_FRACTION = re.compile(r"(\.\d{6})\d+")
DRY_RUN = "kubectl apply --dry-run=server -f FILE, then kubectl diff -f FILE"
NOTE = "written and never applied: kube-noob applies nothing and contacts no cluster"
UNWITNESSED = "not observed in an unwitnessed window"
#: What a run without --flows-unfiltered says, and how to run it again. Whether `hubble observe` was given a filter is
#: not in its output: the records can only show a filter (`_anchors`), never its absence, so the operator states it.
NOT_ASSERTED = (
    "flow export not asserted unfiltered: nothing is 'never seen' and nothing is proposed. Re-run with "
    "--flows-unfiltered once the export was made with no hubble observe filter (no --namespace, --pod, --label, "
    "--port, --verdict or other selection)"
)
ASSERTION = "an operator assertion, not evidence: no file shows it, and the records are still checked for a filter"


# ------------------------------------------------------------------------------------------------- the flow source


@dataclass(frozen=True)
class End:
    ns: str = ""
    pod: str = ""
    ip: str = ""
    labels: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Record:
    """One Hubble flow record, as far as this reader needs it."""

    verdict: str
    drop: str
    direction: str
    reply: bool
    src: End
    dst: End
    proto: str
    port: int | None
    at: str
    when: datetime | None
    node: str
    sport: int | None = None  # the port of the source, which is the server's in a reply


@dataclass(frozen=True)
class Lost:
    """A Hubble LostEvent. ``time`` is when the record was written; ``first`` and ``last`` are the times of the first
    and the last event that was lost (Cilium's flow API, docs.cilium.io/en/stable/_api/v1/flow/README/, LostEvent:
    "first is the timestamp of the first event that was lost", "last is the timestamp of the last event that was
    lost"), which an aggregated record written after a window can place inside it (rt35 H4)."""

    node: str
    at: str
    time: datetime | None
    first: datetime | None
    last: datetime | None

    def reaches(self, start: datetime, end: datetime) -> bool:
        """Whether the loss may fall inside the window. A record that does not say when the loss began reaches back
        from its own time to wherever it began, so only one wholly before the window is clear of it."""
        known = [t for t in (self.first, self.last, self.time) if t is not None]
        if not known:
            return True
        if max(known) < start:
            return False
        return self.first is None or min(known) <= end


@dataclass
class FlowLog:
    """One flow file: its records, its loss records, and what could not be read."""

    path: str
    sha256: str = ""
    lines: int = 0
    unread: int = 0
    noted: int = 0
    records: list[Record] = field(default_factory=list)
    #: Each record that says the source dropped events.
    lost: list[Lost] = field(default_factory=list)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def when(value: Any) -> datetime | None:
    """A record's time. Hubble writes nanoseconds; the fraction is cut to microseconds before it is read."""
    return runtime._time(_FRACTION.sub(r"\1", value)) if isinstance(value, str) else None


def _end(side: Any, address: Any) -> End:
    side = side if isinstance(side, dict) else {}
    raw = side.get("labels")
    labels = frozenset(x for x in raw if isinstance(x, str)) if isinstance(raw, list) else frozenset()
    ip = _text(address).strip()
    return End(_text(side.get("namespace")), _text(side.get("pod_name")), ip, labels)


def _l4(value: Any) -> tuple[str, int | None]:
    if not isinstance(value, dict):
        return "", None
    for proto, body in value.items():
        if not isinstance(proto, str) or not isinstance(body, dict):
            continue
        port = body.get("destination_port")
        if proto.upper() in PROTOCOLS:
            ok = isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536
            return proto.upper(), port if ok else None
        return proto.upper(), None
    return "", None


def _source_port(value: Any) -> int | None:
    held = next((b for b in value.values() if isinstance(b, dict)), {}) if isinstance(value, dict) else {}
    port = held.get("source_port")
    return port if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None


def _record(body: dict[str, Any]) -> Record | Lost | bool | None:
    """A flow, a loss record, None for a record that is no connection (zero events lost), False for a line that is
    not a Hubble record this reader knows."""
    node = _text(body.get("node_name"))
    lost = body.get("lost_events")
    if isinstance(lost, dict):
        raw = lost.get("num_events_lost")
        if raw == 0 or (isinstance(raw, str) and raw.strip() == "0"):
            return None
        at = _text(body.get("time"))
        return Lost(node, at, when(at), when(lost.get("first")), when(lost.get("last")))
    flow = body.get("flow")
    if not isinstance(flow, dict) or not isinstance(flow.get("verdict"), str):
        return False
    addresses = flow.get("IP")
    ip: dict[str, Any] = addresses if isinstance(addresses, dict) else {}
    proto, port = _l4(flow.get("l4"))
    at = _text(flow.get("time")) or _text(body.get("time"))
    return Record(
        verdict=flow["verdict"].upper(),
        drop=_text(flow.get("drop_reason_desc")).upper(),
        direction=_text(flow.get("traffic_direction")).lower(),
        reply=flow.get("is_reply") is True,
        src=_end(flow.get("source"), ip.get("source")),
        dst=_end(flow.get("destination"), ip.get("destination")),
        proto=proto,
        port=port,
        at=at,
        when=when(at),
        node=node or _text(flow.get("node_name")),
        sport=_source_port(flow.get("l4")),
    )


def read(path: str, lines: Iterable[bytes]) -> FlowLog:
    """One flow file, line by line. The digest is of the file's bytes, as `sha256sum` prints it."""
    log = FlowLog(path)
    digest = hashlib.sha256()
    for n, raw in enumerate(lines, start=1):
        if not n % 4096:
            limits.check_time("reading the observed flows", evidence=True)
        digest.update(raw)
        # A byte order mark opens a file, not a line: read off the first line only, as `utf-8-sig` reads it.
        text = raw.decode("utf-8-sig" if n == 1 else "utf-8", "replace").strip()
        if not text:
            continue
        log.lines += 1
        try:
            # A key given twice is refused, so the line is unread (G542): json.loads keeps the last copy.
            body = loads_bounded(text, object_pairs_hook=unique_keys)
        except (ValueError, RecursionError):
            body = None
        found = _record(body) if isinstance(body, dict) else False
        if found is False:
            log.unread += 1
        elif found is None:
            log.noted += 1
        elif isinstance(found, Record):
            log.records.append(found)
        elif isinstance(found, Lost):
            log.lost.append(found)
    log.sha256 = digest.hexdigest()
    return log


def _on(node: str, record_node: str) -> bool:
    """Whether a record's node is this one: Hubble names a node alone or as `cluster/node`."""
    return bool(node) and (record_node == node or record_node.endswith("/" + node))


# ------------------------------------------------------------------------------------------------- what is allowed


@dataclass(frozen=True)
class Cell:
    """One peer and one port entry of one rule: the unit a connection goes through. ``peer`` None is every peer,
    ``port`` None every port; ``policy`` "" is the absence of any policy for the direction (everything allowed)."""

    policy: str
    direction: str
    at: str
    peer: Any
    port: Any
    index: int

    @property
    def default(self) -> bool:
        return not self.policy


def _port_number(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536 else None


def _port_problem(entry: Any) -> str:
    if not isinstance(entry, dict):
        return "is not a mapping"
    if set(entry) - {"protocol", "port", "endPort"}:
        return f"has a field this does not read ({sorted(set(entry) - {'protocol', 'port', 'endPort'})[0]!s:.40})"
    proto = entry.get("protocol", "TCP")
    if proto not in PROTOCOLS:
        return "names a protocol that is not TCP, UDP or SCTP"
    port, end = entry.get("port"), entry.get("endPort")
    if (
        port is not None
        and _port_number(port) is None
        and not (isinstance(port, str) and netpol._PORT_NAME.match(port) and not port.isdigit() and len(port) <= 15)
    ):
        return "has a port that is neither a number from 1 to 65535 nor a port name"
    if end is not None and (_port_number(end) is None or _port_number(port) is None or end < port):
        return "has an endPort that is not a number at or above a numeric port"
    return ""


def _peer_problem(peer: Any) -> str:
    if not isinstance(peer, dict):
        return "is not a mapping"
    keys = set(peer)
    if keys == {"ipBlock"}:
        block = peer["ipBlock"]
        if not isinstance(block, dict) or set(block) - {"cidr", "except"}:
            return "has an ipBlock this cannot read"
        try:
            net = ipaddress.ip_network(str(block.get("cidr")), strict=False)
            cuts = block.get("except")
            for cut in cuts if isinstance(cuts, list) else ([] if cuts is None else [None]):
                inner = ipaddress.ip_network(str(cut), strict=False)
                if inner.version != net.version or not inner.subnet_of(net):  # type: ignore[arg-type]
                    return "has an ipBlock except outside its cidr"
        except ValueError:
            return "has an ipBlock that is not a CIDR"
        return ""
    if not keys or keys - {"podSelector", "namespaceSelector"}:
        return "is not an ipBlock alone or a podSelector and namespaceSelector"
    for key in sorted(keys):
        if peer[key] is not None and _copy_selector(peer[key]) is None:
            return f"has a {key} whose labels are not plain Kubernetes labels"
    return ""


def policy_problem(pol: dict[str, Any]) -> str:
    """Why this NetworkPolicy's rules cannot be read rule by rule, or "". The evaluator's own check first."""
    why = netpol.policy_problem(pol)
    if why:
        return why
    spec = pol["spec"]
    # Nothing from a policy is shown, compared or written until it is plain: its name and every label (rt35 L4).
    if not isinstance(pol["metadata"].get("name"), str) or not tripwires._NAME.match(pol["metadata"]["name"]):
        return "its name is not a plain Kubernetes name"
    if spec.get("podSelector") is not None and _copy_selector(spec["podSelector"]) is None:
        return "spec.podSelector has labels that are not plain Kubernetes labels"
    for direction in DIRECTIONS:
        for i, rule in enumerate(spec.get(direction) or []):
            if set(rule) - {_SIDE[direction], "ports"}:
                return f"spec.{direction}[{i}] has a field this does not read"
            for j, peer in enumerate(rule.get(_SIDE[direction]) or []):
                why = _peer_problem(peer)
                if why:
                    return f"spec.{direction}[{i}].{_SIDE[direction]}[{j}] {why}"
            for j, entry in enumerate(rule.get("ports") or []):
                why = _port_problem(entry)
                if why:
                    return f"spec.{direction}[{i}].ports[{j}] {why}"
    return ""


def cells(pol: dict[str, Any], direction: str, start: int) -> list[Cell]:
    """Every (peer, port entry) of every rule of one direction of one readable policy."""
    meta = pol["metadata"]
    name = f"NetworkPolicy/{meta['namespace']}/{meta.get('name', '')}"
    out: list[Cell] = []
    for i, rule in enumerate(pol["spec"].get(direction) or []):
        peers = rule.get(_SIDE[direction]) or [None]
        ports = rule.get("ports") or [None]
        for j, peer in enumerate(peers):
            for k, port in enumerate(ports):
                at = f"spec.{direction}[{i}]"
                at += f".{_SIDE[direction]}[{j}]" if peer is not None else ""
                at += f" ports[{k}]" if port is not None else ""
                out.append(Cell(name, direction, at, peer, port, start + len(out)))
    return out


def _dns_ports(cell: Cell, review: _Review | None = None, ns: str = "") -> list[int | str]:
    """The DNS ports a cell's port entry names (53, 5353), for an egress cell over UDP or TCP; [] for any other. A
    named port is DNS when a workload of the input that the cell's peer selects declares it on 53 or 5353 with the
    cell's protocol (then it is the number), or when nothing in the input declares it and its name says so (`dns`,
    `dns-tcp`: then it is kept by name, as the policy wrote it; rt35 M2)."""
    port = cell.port
    if cell.direction != "egress" or not isinstance(port, dict) or port.get("protocol", "TCP") not in {"TCP", "UDP"}:
        return []
    named = port.get("port")
    if isinstance(named, str):
        if review is None:
            return []
        found: set[int] = set()
        declared = False
        for ep in review.inv.workloads.values():
            if cell.peer is not None and not netpol._peer_matches(cell.peer, ns, ep, review.inv)[0]:
                continue
            if named in ep.ports:
                declared = True
                number, proto = ep.ports[named]
                if proto == port.get("protocol", "TCP") and number in network.DNS_PORTS:
                    found.add(number)
        if declared:
            return sorted(found)
        return [named] if named.startswith("dns") else []
    low = _port_number(named)
    if low is None:
        return []
    high = _port_number(port.get("endPort")) or low
    return [p for p in sorted(network.DNS_PORTS) if low <= p <= high]


def _selector_shown(sel: Any) -> str:
    if not isinstance(sel, dict) or not (sel.get("matchLabels") or sel.get("matchExpressions")):
        return "all"
    parts = [f"{k}={v}" for k, v in sorted((sel.get("matchLabels") or {}).items())]
    parts += [
        f"{e.get('key')} {e.get('operator')} {','.join(map(str, e.get('values') or []))}".strip()
        for e in sel.get("matchExpressions") or []
        if isinstance(e, dict)
    ]
    return ",".join(parts)


def _peer_shown(peer: Any, ns: str) -> str:
    if peer is None:
        return "any peer"
    if "ipBlock" in peer:
        block = peer["ipBlock"]
        cuts = block.get("except") or []
        return f"ipBlock {block.get('cidr')}" + (f" except {','.join(map(str, cuts))}" if cuts else "")
    where = f"namespaces {_selector_shown(peer['namespaceSelector'])}" if "namespaceSelector" in peer else ns
    return f"pods {_selector_shown(peer.get('podSelector'))} in {where}"


def _port_shown(port: Any) -> str:
    if port is None:
        return "any port"
    proto = port.get("protocol", "TCP")
    if port.get("port") is None:
        return f"any {proto} port"
    return f"{proto} {port['port']}" + (f"-{port['endPort']}" if port.get("endPort") is not None else "")


def cell_shown(cell: Cell, ns: str) -> str:
    if cell.default:
        return f"every {cell.direction} connection (no NetworkPolicy selects this workload for {cell.direction})"
    return f"{_SIDE[cell.direction]} {_peer_shown(cell.peer, ns)}, {_port_shown(cell.port)}"


# -------------------------------------------------------------------------------------------------- what was seen


@dataclass(frozen=True)
class Peer:
    """The other end of a connection: a workload of the input, an address outside the cluster, or something no
    NetworkPolicy selector can name (``kind`` other, with why)."""

    kind: str
    ref: str = ""
    ns: str = ""
    ip: str = ""
    why: str = ""

    @property
    def shown(self) -> str:
        if self.kind == "workload":
            return self.ref
        if self.kind == "external":
            return f"{self.ip} (outside the cluster)"
        if self.kind == "apiserver":
            return f"{self.ip} (the API server, outside the cluster)"
        return self.why


@dataclass
class Seen:
    """One distinct connection of one workload in one direction, however many records showed it."""

    peer: Peer
    proto: str
    port: int | None
    count: int = 0
    last: str = ""

    @property
    def shown(self) -> str:
        port = f"{self.proto} {self.port}" if self.port is not None else (self.proto or "no protocol")
        return f"{self.peer.shown}, {port}"


def _who(e: End) -> tuple[str, str]:
    """One end of a connection: the pod, whatever address a record gives it, or else the address."""
    return (e.ns, e.pod) if e.pod else ("", e.ip)


def _net(ip: str) -> netpol.IPNet | None:
    try:
        return ipaddress.ip_network(runtime._address(ip), strict=False)
    except ValueError:
        return None


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


class _Review:
    """Everything the comparison of one input shares."""

    def __init__(self, docs: list[dict[str, Any]], cni: str | None) -> None:
        self.docs = docs
        self.cni = cni
        every = ap._sites(ap.Inventory.from_documents(docs), owned=True)
        self.named = sorted(zip(network._refs(every), every, strict=True), key=lambda rs: rs[0])
        self.sites = dict(self.named)
        self.belongs = tripwires._belonging(self.named)
        self.w = runtime._Workloads(self.named)
        self.inv = netpol.Inventory(list(docs), cni=cni)
        self.placed = canary.placement(self.named)
        self.namespaces = {
            str(ap._name(d)) for d in docs if d.get("kind") == "Namespace" and isinstance(d.get("metadata"), dict)
        }
        self._asked: dict[tuple[str, int | None], set[int]] = {}
        self.count: dict[str, int] = {}
        for site in every:
            self.count[site.ref] = self.count.get(site.ref, 0) + 1

    def top(self, ref: str) -> set[str]:
        """The workloads nothing else in the input owns that this one is, or is a ReplicaSet, Job or Pod of."""
        above = {b for b in self.belongs.get(ref, set()) if not self.belongs.get(b)}
        return above or ({ref} if not self.belongs.get(ref) else set())

    def of_pod(self, ns: str, pod: str) -> set[str]:
        out: set[str] = set()
        for ref in self.w.of_pod(ns, pod) if ns and pod else []:
            out |= self.top(ref)
        return out

    def endpoint(self, ref: str) -> netpol.Endpoint | None:
        parts = ref.split("/")
        if len(parts) != 3 or "[" in ref or "#" in ref:
            return None
        return self.inv.workloads.get((parts[1], parts[0].lower(), parts[2]))

    def asked(self, ref: str, port: int | None) -> set[int]:
        """The ports of a workload's pods behind the Services that are asked at ``port``."""
        if (ref, port) not in self._asked:
            me, site = self.endpoint(ref), self.sites.get(ref)
            out: set[int] = set()
            boxes = _dicts(site.spec.get("containers")) if site is not None else []
            names = {p.get("name"): p.get("containerPort") for c in boxes[::-1] for p in _dicts(c.get("ports"))[::-1]
                     if isinstance(p.get("name"), str)}  # fmt: skip
            for d in self.docs:
                want = ap._get(d, "spec", "selector")
                if me is None or d.get("kind") != "Service" or ap._ns(d) != me.namespace:
                    continue
                if not want or not isinstance(want, dict):
                    continue
                if any(me.labels.get(str(k)) != str(v) for k, v in want.items()):
                    continue
                for p in _dicts(ap._get(d, "spec", "ports")):
                    if p.get("port") == port:
                        target = p.get("targetPort") or port
                        out |= {
                            x for x in (names.get(target) if isinstance(target, str) else target,) if isinstance(x, int)
                        }
            self._asked[ref, port] = out
        return self._asked[ref, port]

    def belongs_lower(self, ns: str, kind: str, name: str) -> bool:
        """Whether the workload the evaluator keys `(ns, kind, name)` is owned by another in the input."""
        for ref in self.sites:
            parts = ref.split("/")
            if len(parts) == 3 and (parts[1], parts[0].lower(), parts[2]) == (ns, kind, name):
                return bool(self.belongs.get(ref))
        return False

    def peer(self, end: End, direction: str) -> Peer:
        reserved = sorted(x for x in end.labels if x.startswith("reserved:"))
        if end.pod and end.ns:
            refs = sorted(self.of_pod(end.ns, end.pod))
            if len(refs) == 1 and self.endpoint(refs[0]) is not None:
                return Peer("workload", refs[0], end.ns, end.ip)
            what = "a pod the input does not hold" if not refs else "a pod two workloads of the input could own"
            return Peer("other", ns=end.ns, ip=end.ip, why=f"{what}, {end.ns}/{end.pod}")
        if "reserved:kube-apiserver" in reserved and "reserved:world" in reserved and _net(end.ip) is not None:
            # A managed control plane: outside the cluster, so an ipBlock names it, and not an address to pin.
            return Peer("apiserver", ip=runtime._address(end.ip), why=f"the API server at {end.ip}")
        if "reserved:world" in reserved and len(reserved) == 1 and _net(end.ip) is not None:
            return Peer("external", ip=runtime._address(end.ip))
        if "reserved:host" in reserved and direction == "ingress":
            return Peer("own-node", ip=end.ip, why="the pod's own node")
        if reserved and _net(end.ip) is not None:
            return Peer("entity", ip=runtime._address(end.ip), why=f"{end.ip} ({', '.join(reserved)})")
        return Peer("other", ip=end.ip, why=f"an end the flow source does not identify ({end.ip or 'no address'})")


def _far(review: _Review, peer: Peer) -> netpol.Endpoint | None:
    """The other end as the evaluator matches one: a workload of the input, or an address outside the cluster. A
    node, the in-cluster API server and Cilium's other entities are not matched at all: Cilium matches an ipBlock
    against them only under policy-cidr-match-mode, which no file here states, so whether a rule's ipBlock allowed
    the connection cannot be decided (rt35 M1)."""
    if peer.kind == "workload":
        return review.endpoint(peer.ref)
    if peer.kind in {"external", "apiserver"}:
        net = _net(peer.ip)
        return netpol.Endpoint(namespace=None, ref=peer.ip, net=net) if net is not None else None
    return None


def _matches(review: _Review, cell: Cell, ns: str, me: netpol.Endpoint, other: netpol.Endpoint, seen: Seen) -> bool:
    """Whether a connection goes through this cell, by the evaluator's own peer and port matching."""
    if cell.default:
        return True
    if cell.peer is not None and not netpol._peer_matches(cell.peer, ns, other, review.inv)[0]:
        return False
    dest = other if cell.direction == "egress" else me
    return cell.port is None or (
        seen.port is not None and netpol._port_matches([cell.port], seen.port, seen.proto, dest)[0]
    )


def _reads_namespace_labels(sel: Any) -> bool:
    """Whether a namespaceSelector needs the namespace's own labels: anything but `{}` and the name label."""
    if not isinstance(sel, dict):
        return False
    keys = network.selector_keys(sel)
    return bool(keys - {_NS_NAME})


# ------------------------------------------------------------------------------------------------- the witness


def _anchors(records: list[Record], own_ns: set[str], own_pods: set[tuple[str, str]]) -> list[str]:
    """What every record of one node has in common that a `hubble observe` filter would also give it (rt35 H2).

    A filter keeps the records that match it, so a filtered export is one whose records all share the thing it
    filtered on: one source namespace or pod (`--from-namespace`, `--from-pod`), one destination namespace or pod
    (`--to-namespace`, `--to-pod`), one namespace or pod at either end (`--namespace`, `--pod`), one destination
    port (`--to-port`, `--port`). A complete export of a node that runs more than one thing shares none of these,
    so sharing one is read as a filter: it cannot be told from a node so quiet that it has one, and either way
    silence about every other peer is not evidence. A namespace or pod at either end of every record is the
    workload's own to share: an export filtered to the workload itself holds all of its connections.

    What this cannot see is said in the file's header: a filter naming several namespaces or pods, a label or
    identity filter, and a port list leave records that share nothing."""
    if not records:
        return []
    out: list[str] = []

    def one(values: set[str], what: str) -> None:
        if len(values) == 1:
            out.append(f"{what} ({next(iter(values)) or 'none'})")

    one({r.src.ns for r in records}, "one source namespace")
    one({r.dst.ns for r in records}, "one destination namespace")
    one({f"{r.src.ns}/{r.src.pod}" if r.src.pod else "" for r in records}, "one source pod")
    one({f"{r.dst.ns}/{r.dst.pod}" if r.dst.pod else "" for r in records}, "one destination pod")
    one({str(r.port) if r.port is not None else "" for r in records}, "one destination port")
    either_ns = set.intersection(*({r.src.ns, r.dst.ns} for r in records)) - own_ns - {""}
    either_pod = set.intersection(*({(r.src.ns, r.src.pod), (r.dst.ns, r.dst.pod)} for r in records)) - own_pods
    either_pod = {p for p in either_pod if p[1]}
    if either_ns:
        out.append(f"namespace {sorted(either_ns)[0]} at one end")
    if either_pod:
        out.append(f"pod {'/'.join(sorted(either_pod)[0])} at one end")
    return out


def _witness(
    review: _Review,
    ref: str,
    logs: list[FlowLog],
    window: tuple[datetime, datetime] | None,
    subjects: dict[tuple[str, str], set[str]],
    ghosts: list[str],
    unfiltered: bool,
) -> tuple[list[str], list[str]]:
    """(why the window is not witnessed for this workload -- [] when it is, the nodes it ran on). ``unfiltered``: the
    operator's assertion that the export was made with no filter. Without it nothing is witnessed; with it every
    check below still runs, and what the records share can still refuse the window: it overrides nothing."""
    why: list[str] = []
    if not unfiltered:
        why.append(NOT_ASSERTED)
    if window is None:
        why.append("no window was stated (--window-start and --window-end)")
    unread = sum(log.unread for log in logs)
    if unread:
        why.append(
            f"{unread} line(s) of the flow file(s) could not be read as Hubble records: what they would have shown is "
            "missing, not absent"
        )
    if not logs:
        why.append("no flow file was given")
    placed = review.placed
    if ref in placed.idle:
        why.append("it runs no pod in the input, so where it ran during the window is not known")
    elif ref in placed.unknown:
        why.append("the input names no node for its pods: export the Pods with their status")
    short = [(wanted, have) for r, wanted, have in placed.short if r == ref]
    if short:
        wanted, have = short[0]
        shown = wanted if wanted is not None else "a number the input does not give"
        why.append(f"the input exports {have} of the {shown} pod(s) it runs: a pod nobody exported may be elsewhere")
    if ghosts:
        why.append(
            f"the flows name {len(ghosts)} pod(s) of it that the input does not hold ({', '.join(ghosts[:3])}"
            f"{', ...' if len(ghosts) > 3 else ''}): a pod that ran in the window and is gone, on a node nothing here "
            "names"
        )
    nodes = sorted({node for node, _ in placed.keys.get(ref, set())})
    pods: list[tuple[str, str, str, datetime | None]] = []
    for other, site in review.named:
        obj = site.obj
        if obj.get("kind") != "Pod" or ref not in review.top(other):
            continue
        status = obj.get("status")
        if isinstance(status, dict) and status.get("phase") in {"Succeeded", "Failed"}:
            continue
        node = site.spec.get("nodeName")
        created = when(ap._get(obj, "metadata", "creationTimestamp"))
        pods.append((ap._ns(obj), ap._name(obj), node if isinstance(node, str) else "", created))
    if window is None:
        return why, nodes
    start, end = window
    for ns, pod, node, created in pods:
        if created is None:
            why.append(f"pod {ns}/{pod} does not say when it was created, so whether it ran for the whole window")
        elif created > start:
            why.append(
                f"pod {ns}/{pod} was created after the window started: where the pod before it ran is not in the input"
            )
        if not node:
            # Beside a placed sibling it used to pass: a pod with no node is a pod nobody can bracket (rt35 L2).
            why.append(f"pod {ns}/{pod} names no node, so no record can be placed beside it")
        elif not any(_on(node, seen_on) for seen_on in subjects.get((ns, pod), set())):
            why.append(
                f"the flow source shows no forwarded record of pod {ns}/{pod} from its node {node}: whether it exports "
                "that pod's forwarded connections cannot be told"
            )
    for node in nodes:
        for direction in DIRECTIONS:
            # Forwarded records only: an export of drops alone (`hubble observe --verdict DROPPED`) brackets the
            # window and shows no connection that was allowed, which is every path "never seen" (rt35 H1).
            times = [
                r.when
                for log in logs
                for r in log.records
                if r.direction == direction and r.when is not None and r.verdict == "FORWARDED" and _on(node, r.node)
            ]
            if not any(t <= start for t in times):
                why.append(f"node {node}: no forwarded {direction} record at or before the window's start")
            if not any(t >= end for t in times):
                why.append(f"node {node}: no forwarded {direction} record at or after the window's end")
        own_pods = {(ns, pod) for ns, pod, _node, _created in pods}
        own_ns = {ns for ns, _pod in own_pods}
        for what in _anchors([r for log in logs for r in log.records if _on(node, r.node)], own_ns, own_pods):
            why.append(
                f"node {node}: every record from it has {what}: an export filtered to that (hubble observe "
                "--namespace, --pod, --from-namespace, --to-pod, --port) and a complete one read the same; export "
                "the node's flows unfiltered"
            )
        for log in logs:
            for lost in log.lost:
                if lost.node and not _on(node, lost.node):
                    continue
                if lost.reaches(start, end):
                    where = lost.node or "a node the record does not name"
                    why.append(
                        f"node {node}: the flow source dropped events in the window ({where}, {lost.at or 'no time'})"
                    )
                    break
    return list(dict.fromkeys(why)), nodes


# ------------------------------------------------------------------------------------------------- the comparison


def _capped(out: dict[str, Any], key: str, items: list[Any]) -> None:
    out[key] = items[:MAX_LISTED]
    out[f"{key}Withheld"] = max(0, len(items) - MAX_LISTED)


def _refusals(review: _Review, ref: str, site: Any) -> list[str]:
    """Why this workload's current policies cannot be evaluated; [] when they can."""
    why: list[str] = []
    inv = review.inv
    me = review.endpoint(ref)
    if review.count.get(site.ref, 0) > 1 or "#" in ref:
        why.append("the input holds two objects of this name, and the evaluator keeps one")
    if me is None:
        return [*why, "the NetworkPolicy evaluator cannot resolve its pod spec"]
    if not site.template.labels_complete:
        why.append("an operator sets its pods' labels from objects the input does not hold")
    ns = str(me.namespace)
    tiers = sorted({str(d.get("kind")) for d in review.docs if d.get("kind") in _ADMIN_KINDS})
    if tiers:
        in_force = bool(inv.admin or inv.baseline or inv.cnp_admin.policies or inv.cnp_baseline.policies)
        if not review.cni:
            why.append(
                f"{', '.join(tiers)} in the input and no --cni: whether the cluster's CNI enforces that tier is not "
                "known (Calico 3.32 and later ignore AdminNetworkPolicy)"
            )
        elif inv.enforcement_unknown or inv.unknown_apis:
            why.append(f"{', '.join(tiers)}: {inv.enforcement_unknown_why}")
        elif in_force:
            why.append(
                f"{', '.join(tiers)} is enforced by {review.cni} and decides before NetworkPolicy; this comparison "
                "reads the NetworkPolicy tier only"
            )
    if inv.tier_unreadable or inv.unreadable_cluster_scoped:
        why.append("an admin-tier policy in the input cannot be read")
    cluster = sorted({str(d.get("kind")) for d in review.docs if d.get("kind") in _CLUSTER_UNREAD})
    if cluster:
        why.append(f"{', '.join(cluster)} in the input decides beside NetworkPolicy and is not read (CNI semantics)")
    local = sorted({str(d.get("kind")) for d in review.docs if d.get("kind") in _NAMESPACE_UNREAD and ap._ns(d) == ns})
    if local:
        why.append(f"{', '.join(local)} in namespace {ns} decides beside NetworkPolicy and is not read (CNI semantics)")
    if ns not in review.namespaces:
        why.append(
            f"Namespace {ns} is not in the input, so whether these are all of its policies, and what its labels "
            "select, cannot be told"
        )
    from kube_noob.audit.rules import refusal

    for d in review.docs:
        if d.get("kind") != "NetworkPolicy" or (ap._get(d, "metadata", "namespace") or "default") != ns:
            continue
        held = d.get("metadata")
        meta: dict[str, Any] = held if isinstance(held, dict) else {}
        pol = {**d, "metadata": {**meta, "namespace": ns}}
        name = tripwires._safe(str(meta.get("name", "")))
        problem = refusal(Document(index=0, data=d)) or policy_problem(pol)
        if problem:
            why.append(f"NetworkPolicy {name} cannot be read ({tripwires._safe(str(problem))})")
            continue
        added = network.selector_keys(pol["spec"].get("podSelector")) & network.CONTROLLER_LABELS - set(me.labels)
        if added and site.obj.get("kind") != "Pod":
            why.append(
                f"whether NetworkPolicy {name} selects its pods cannot be told (a controller adds "
                f"{', '.join(sorted(added))})"
            )
    return why


def _grid(selecting: list[dict[str, Any]], direction: str) -> tuple[list[dict[str, Any]], list[Cell]]:
    """(the policies that isolate this direction, their cells); one default cell, allowing all, when none does."""
    policies = [p for p in selecting if _TYPE[direction] in netpol.policy_types(p["spec"])]
    grid: list[Cell] = []
    for p in policies:
        grid += cells(p, direction, len(grid))
    if not policies:
        grid = [Cell("", direction, "", None, None, 0)]
    return policies, grid


def _hits(
    review: _Review, grid: list[Cell], ns: str, me: netpol.Endpoint, peer: Peer, far: netpol.Endpoint, s: Seen
) -> tuple[list[Cell], list[str]]:
    """(the cells a connection to ``far`` goes through, why a cell could not be asked): a cell that selects namespaces
    by label is not asked about a namespace the input does not hold."""
    hits: list[Cell] = []
    unread: list[str] = []
    for cell in grid:
        sel = cell.peer.get("namespaceSelector") if isinstance(cell.peer, dict) else None
        if peer.kind == "workload" and _reads_namespace_labels(sel) and str(far.namespace) not in review.namespaces:
            unread.append(
                f"{cell.policy} {cell.at} selects namespaces by label, and Namespace {far.namespace} is not in the "
                "input"
            )
            continue
        if _matches(review, cell, ns, me, far, s):
            hits.append(cell)
    return hits, unread


class Allows:
    """Whether a reviewed workload's NetworkPolicies, as the input holds them, allow one connection out that a flow
    log shows went through -- asked of the same grid, peer reading and matching `posture netpol` compares a flow
    with (:func:`compile_documents`), so there is one evaluator of a flow against a policy (G536). ``posture
    contain`` asks it: a connection the policies do not allow that went through anyway is the CNI not enforcing them.

    The answer is True (allowed), False (not), or None with why it cannot be told -- every reason `posture netpol`
    refuses a workload for, and a peer no NetworkPolicy selector can name unless no cell could allow anything."""

    def __init__(self, docs: list[dict[str, Any]], cni: str | None) -> None:
        self.why = ""
        self.review: _Review | None = None
        try:
            self.review = _Review(docs, cni)
        except (AttributeError, TypeError, ValueError) as exc:
            self.why = f"the NetworkPolicy evaluator could not read this input ({type(exc).__name__})"
        self._refusals: dict[str, list[str]] = {}

    def _me(self, ref: str) -> tuple[netpol.Endpoint | None, str]:
        review = self.review
        if review is None:
            return None, self.why
        site = review.sites.get(ref)
        if site is None:
            return None, "the NetworkPolicy evaluator does not hold this workload"
        if ref not in self._refusals:
            self._refusals[ref] = _refusals(review, ref, site)
        problems = self._refusals[ref]
        me = review.endpoint(ref)
        if problems or me is None:
            return None, "; ".join(problems) or "the NetworkPolicy evaluator cannot resolve its pod spec"
        return me, ""

    def egress(self, ref: str, dst: End, proto: str, port: int | None) -> tuple[bool | None, str]:
        """Whether the policies of ``ref`` allow a connection out to ``dst`` on ``proto``/``port``."""
        me, why = self._me(ref)
        if me is None or self.review is None:
            return None, why
        review = self.review
        ns = str(me.namespace)
        _, grid = _grid(_selecting(review, ns, me), "egress")
        peer = review.peer(dst, "egress")
        far = _far(review, peer)
        s = Seen(peer, proto, port)
        if far is None or proto not in PROTOCOLS or port is None:
            if not grid:
                return False, ""  # nothing at all is allowed out: what the other end is changes nothing
            # Only a cell open to every peer on every port can be asked about an end no selector names (rt35 M1).
            if any(c.default or (c.peer is None and c.port is None) for c in grid):
                return True, ""
            return None, f"no NetworkPolicy selector can name {peer.shown}"
        hits, unread = _hits(review, grid, ns, me, peer, far, s)
        if hits:
            return True, ""
        if unread:
            return None, "; ".join(unread)
        return False, ""


def _selecting(review: _Review, ns: str, me: netpol.Endpoint) -> list[dict[str, Any]]:
    return [
        p
        for p in review.inv.policies
        if p["metadata"]["namespace"] == ns and netpol.selector_matches(p["spec"].get("podSelector"), me.labels)
    ]


def _also_allows(review: _Review, cell: Cell, ns: str, me: netpol.Endpoint, used: list[Seen]) -> list[str]:
    """What a used cell allows beyond the connections seen through it, as far as the input shows."""
    more: list[str] = []
    port = cell.port
    seen_ports = sorted({(s.proto, s.port) for s in used})
    if port is None:
        more.append("every port, where " + ", ".join(f"{p} {n}" for p, n in seen_ports) + " was seen")
    elif port.get("port") is None or port.get("endPort") not in (None, port.get("port")):
        more.append(f"{_port_shown(port)}, where " + ", ".join(f"{p} {n}" for p, n in seen_ports) + " was seen")
    peer = cell.peer
    if peer is None:
        more.append("every peer, where " + str(len({s.peer for s in used})) + " was seen")
    elif "ipBlock" in peer:
        net = _net(str(peer["ipBlock"].get("cidr")))
        if net is not None and net.num_addresses > len({s.peer.ip for s in used}):
            more.append(f"{net} ({net.num_addresses} addresses), where {len({s.peer.ip for s in used})} was seen")
    else:
        seen_refs = {s.peer.ref for s in used}
        others = sorted(
            f"{kind.title()}/{other_ns}/{name}"
            for (other_ns, kind, name), ep in review.inv.workloads.items()
            if netpol._peer_matches(peer, ns, ep, review.inv)[0]
            and not any(r.lower() == f"{kind}/{other_ns}/{name}" for r in seen_refs)
            and not review.belongs_lower(other_ns, kind, name)
        )
        if others:
            more.append(
                "also " + ", ".join(tripwires._safe(o) for o in others[:5]) + (" and more" if len(others) > 5 else "")
            )
    return more


def _copy_selector(sel: Any) -> dict[str, Any] | None:
    """A selector of the input, as it may be written: plain label keys and values only, else None."""
    if not isinstance(sel, dict) or set(sel) - {"matchLabels", "matchExpressions"}:
        return None
    out: dict[str, Any] = {}
    labels = sel.get("matchLabels")
    if labels:
        if not isinstance(labels, dict) or not all(
            isinstance(k, str)
            and isinstance(v, str)
            and tripwires._LABEL_KEY.match(k)
            and tripwires._LABEL_VALUE.match(v)
            for k, v in labels.items()
        ):
            return None
        out["matchLabels"] = dict(sorted(labels.items()))
    exprs = sel.get("matchExpressions")
    if exprs:
        kept = []
        for e in exprs:
            values = e.get("values") or []
            if (
                set(e) - {"key", "operator", "values"}
                or not isinstance(e.get("key"), str)
                or not tripwires._LABEL_KEY.match(e["key"])
                or e.get("operator") not in {"In", "NotIn", "Exists", "DoesNotExist"}
                or not all(isinstance(v, str) and tripwires._LABEL_VALUE.match(v) for v in values)
            ):
                return None
            kept.append({"key": e["key"], "operator": e["operator"], **({"values": list(values)} if values else {})})
        out["matchExpressions"] = kept
    return out


def _copy_peer(peer: Any) -> dict[str, Any] | None:
    """A peer of the input's own policy, for the DNS it allows: copied field by field, or None when it holds
    anything that is not a plain label or a CIDR."""
    if peer is None:
        return {}
    if "ipBlock" in peer:
        block = peer["ipBlock"]
        try:
            out: dict[str, Any] = {"cidr": str(ipaddress.ip_network(str(block.get("cidr")), strict=False))}
            if block.get("except"):
                out["except"] = [str(ipaddress.ip_network(str(x), strict=False)) for x in block["except"]]
        except ValueError:
            return None
        return {"ipBlock": out}
    copied: dict[str, Any] = {}
    for key in ("namespaceSelector", "podSelector"):
        if key in peer:
            sel = _copy_selector(peer[key] if peer[key] is not None else {})
            if sel is None:
                return None
            copied[key] = sel
    return copied


def _peer_selector(review: _Review, me_ns: str, peer: Peer) -> tuple[dict[str, Any] | None, str]:
    """The NetworkPolicy peer that names an observed peer, or (None, why it cannot be written)."""
    if peer.kind == "external":
        net = _net(peer.ip)
        if net is None:
            return None, f"{tripwires._safe(peer.ip)} is not an address"
        return {"ipBlock": {"cidr": str(net)}}, ""
    if peer.kind == "apiserver":
        # One observed address of a managed control plane is not the control plane: it rotates (rt35 L3).
        return None, (
            f"{peer.why} is one address of a control plane outside the cluster, which a provider may change: a /32 "
            "would break the workload's API access; write that rule by hand with the control plane's stable range"
        )
    if peer.kind != "workload" or peer.ref not in review.sites:
        return None, f"{tripwires._safe(peer.shown)} is nothing a NetworkPolicy peer can name"
    site = review.sites[peer.ref]
    ident, why = tripwires._identity(peer.ref, site)
    if ident is None:
        return None, f"the peer {tripwires._safe(peer.ref)} cannot be named: {why}"
    labels, origin = tripwires._match_labels(ident[0], peer.ref, site)
    if not labels:
        return None, f"the peer {tripwires._safe(peer.ref)} cannot be selected: {origin}"
    out: dict[str, Any] = {}
    if ident[1] != me_ns:
        out["namespaceSelector"] = {"matchLabels": {_NS_NAME: ident[1]}}
    out["podSelector"] = {"matchLabels": labels}
    return out, ""


def _policy_name(kind: str, name: str) -> str:
    return tripwires._policy_name("observed", kind, name)


def _rules(
    review: _Review, ns: str, direction: str, kept: list[Seen], dns_cells: list[Cell]
) -> tuple[list[dict[str, Any]] | None, str, list[str]]:
    """(the direction's rules, "", the DNS kept unseen) or (None, why a connection cannot be kept, [])."""
    by_peer: dict[str, tuple[dict[str, Any], set[tuple[str, int | str]]]] = {}
    for seen in sorted(kept, key=lambda s: (s.peer.kind, s.peer.ref, s.peer.ip, s.proto, s.port or 0)):
        peer, why = _peer_selector(review, ns, seen.peer)
        if peer is None or seen.port is None:
            return None, why or f"{seen.shown} has no port a NetworkPolicy can name", []
        key = sanitize_key(peer)
        by_peer.setdefault(key, (peer, set()))[1].add((seen.proto, seen.port))
    kept_unseen: list[str] = []
    for cell in dns_cells:
        peer = _copy_peer(cell.peer)
        if peer is None:
            return None, f"the DNS rule at {cell.policy} {cell.at} holds a selector that is not plain labels", []
        proto = cell.port.get("protocol", "TCP")
        ports = {(proto, p) for p in _dns_ports(cell, review, ns)}
        key = sanitize_key(peer)
        have = by_peer.setdefault(key, (peer, set()))[1]
        if not ports <= have:
            kept_unseen.append(f"{cell.policy} {cell.at}: {_peer_shown(cell.peer, ns)}, {_port_shown(cell.port)}")
        have |= ports
    rules = []
    for _, (peer, ports) in sorted(by_peer.items()):
        rule: dict[str, Any] = {}
        if peer:
            rule[_SIDE[direction]] = [peer]
        rule["ports"] = [
            {"protocol": proto, "port": port} for proto, port in sorted(ports, key=lambda t: (t[0], str(t[1]).zfill(5)))
        ]
        rules.append(rule)
    return rules, "", kept_unseen


def sanitize_key(value: Any) -> str:
    """One spelling of a small structure, to group by."""
    return yaml.safe_dump(value, sort_keys=True, default_flow_style=True, width=4096)


def compile_documents(
    docs: list[Any],
    logs: list[FlowLog],
    *,
    window: tuple[str, str] | None = None,
    cni: str | None = None,
    namespaces: tuple[str, ...] = (),
    unfiltered: bool = False,
) -> dict[str, Any]:
    """The comparison and the proposals for the reviewed workloads. ``window``: (start, end) as RFC 3339 times with a
    zone. ``namespaces``: review only the workloads of these (the rest of the input still names the peers).
    ``unfiltered``: the operator asserts the flow export was made with no filter (--flows-unfiltered); without it
    no window is witnessed. Under ``refused``: each reviewed workload whose current policies cannot be evaluated --
    the command refuses the whole run then (exit 2) and writes nothing."""
    from kube_noob import __version__

    data = [d for d in docs if isinstance(d, dict)]
    stated: tuple[datetime, datetime] | None = None
    if window is not None:
        stated = (runtime.parse_time(window[0]), runtime.parse_time(window[1]))
        if stated[0] >= stated[1]:
            raise ConfigError("the window's start is not before its end")
    try:
        review = _Review(data, cni)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ConfigError(
            f"the NetworkPolicy evaluator could not read this input ({type(exc).__name__}: {exc})"
        ) from exc
    digest = tripwires.canonical_digest(docs)
    reviewed = [
        (ref, site)
        for ref, site in review.named
        if not review.belongs[ref] and (not namespaces or ap._ns(site.obj) in namespaces)
    ]
    if not reviewed:
        raise ConfigError(
            "no workload to review"
            + (f" in namespace(s) {', '.join(namespaces)}" if namespaces else "")
            + ": the input holds no pod spec there"
        )
    # A forwarded record goes to the workloads at both ends of it. `traffic_direction` does not say whose end it is
    # about: Cilium 1.19 writes EGRESS for the way there at the client's node and at the server's too, and INGRESS only
    # for the way back (G675; read off a cluster by scripts/default_deny_kind_test.py). Read as the record's own end, no
    # workload was ever asked, and a proposal closed what comes in. A drop stays with the end its direction names, whose
    # policy decided it.
    seen: dict[tuple[str, str], dict[tuple[Peer, str, int | None, str], Seen]] = {}
    there: set[tuple[Any, Any, str, int | None]] = set()
    answers: dict[tuple[End, End, str, int | None], Record] = {}
    strange: dict[tuple[str, str], dict[str, int]] = {}
    subjects: dict[tuple[str, str], set[str]] = {}
    unplaced = 0
    own_node: dict[tuple[str, str], int] = {}
    ghosts: dict[str, set[str]] = {}
    reviewed_refs = {ref for ref, _ in reviewed}
    for n, r in enumerate(rec for log in logs for rec in log.records):
        if not n % 4096:
            limits.check_time("placing the observed flows", evidence=True)
        owners: dict[str, set[str]] = {}
        sides = {"egress": (r.src, r.dst), "ingress": (r.dst, r.src)}
        decided = r.verdict == "DROPPED" and r.drop in POLICY_DROPS
        if r.direction in DIRECTIONS:
            for direction, (subject, _) in sides.items():
                if not (subject.pod and subject.ns):
                    continue
                refs = review.of_pod(subject.ns, subject.pod) & reviewed_refs
                if r.verdict == "FORWARDED":
                    # Only a forwarded record shows the source exports what this comparison reads (rt35 H1).
                    subjects.setdefault((subject.ns, subject.pod), set()).add(r.node)
                if (subject.ns, subject.pod) not in review.w._pods:
                    # A pod of the workload that the input does not hold: where it ran is not known (rt35 H3).
                    for ref in refs:
                        ghosts.setdefault(ref, set()).add(f"{subject.ns}/{subject.pod}")
                if refs and (not decided or direction == r.direction):
                    owners[direction] = refs
        else:
            # A record with no direction this reader knows: held against every reviewed workload at either end.
            for ref in {x for end in (r.src, r.dst) for x in review.of_pod(end.ns, end.pod) & reviewed_refs}:
                for direction in DIRECTIONS:
                    bucket = strange.setdefault((ref, direction), {})
                    what = f"a record with no traffic direction ({r.verdict.lower()})"
                    bucket[what] = bucket.get(what, 0) + 1
            continue
        if not owners:
            unplaced += 1
            continue
        if r.verdict in _NOT_A_VERDICT:
            continue  # a trace point: the record still shows the source was watching
        if r.reply:
            if r.verdict == "FORWARDED":
                answers.setdefault((r.dst, r.src, r.proto, r.sport), r)
            continue
        there.add((_who(r.src), _who(r.dst), r.proto, r.port))
        if r.verdict == "DROPPED":
            state = "denied" if r.drop in POLICY_DROPS else f"dropped:{r.drop or 'no reason given'}"
        elif r.verdict == "FORWARDED":
            state = "forwarded"
        else:
            state = f"verdict:{r.verdict}"
        for direction, refs in owners.items():
            peer = review.peer(sides[direction][1], direction)
            for ref in refs:
                key = (ref, direction)
                if peer.kind == "own-node":
                    own_node[key] = own_node.get(key, 0) + 1
                    continue
                tally = seen.setdefault(key, {}).setdefault((peer, r.proto, r.port, state), Seen(peer, r.proto, r.port))
                tally.count += 1
                tally.last = max(tally.last, r.at)
    # The way back alone is a connection too. It names the port of the Service where one was asked, so which port of
    # the pod it was is not said, and nothing is tightened for its two ends.
    for n, ((client, server, proto, port), r) in enumerate(answers.items()):
        if not n % 256:
            limits.check_time("placing the observed flows", evidence=True)
        refs = review.of_pod(server.ns, server.pod)
        if any(
            (_who(client), _who(server), proto, p) in there
            for p in {port, *(x for ref in refs for x in review.asked(ref, port))}
        ):
            continue
        for direction, own, other in (("egress", client, server), ("ingress", server, client)):
            peer = review.peer(other, direction)
            for ref in review.of_pod(own.ns, own.pod) & reviewed_refs if peer.kind != "own-node" else ():
                tally = seen.setdefault((ref, direction), {}).setdefault(
                    (peer, proto, port, f"verdict:{_ANSWER}"), Seen(peer, proto, port)
                )
                tally.count += 1
                tally.last = max(tally.last, r.at)
    workloads: list[dict[str, Any]] = []
    refused: list[dict[str, str]] = []
    proposals: list[dict[str, Any]] = []
    for ref, site in reviewed:
        limits.check_time("comparing the policies with the observed flows")
        problems = _refusals(review, ref, site)
        me = review.endpoint(ref)
        if problems or me is None:
            refused += [{"workload": ref, "reason": why} for why in problems]
            continue
        ns = str(me.namespace)
        why_not, nodes = _witness(review, ref, logs, stated, subjects, sorted(ghosts.get(ref, ())), unfiltered)
        witnessed = not why_not
        entry: dict[str, Any] = {"workload": ref, "witnessed": witnessed, "nodes": nodes}
        _capped(entry, "unwitnessed", why_not)
        selecting = _selecting(review, ns, me)
        blocked: list[str] = []
        tighten = False
        kept: dict[str, list[Seen]] = {}
        dns_kept: dict[str, list[Cell]] = {}
        dns_twins: list[str] = []
        cut: list[str] = []
        directions: dict[str, Any] = {}
        for direction in DIRECTIONS:
            policies, grid = _grid(selecting, direction)
            used: dict[int, list[Seen]] = {}
            denied: list[str] = []
            unexplained: list[dict[str, str]] = []
            otherwise: dict[str, int] = {}
            meant: list[str] = []  # dropped for a reason that is no policy's, and never seen to pass
            keep: list[Seen] = []
            for (peer, _proto, _port, state), s in sorted(
                seen.get((ref, direction), {}).items(), key=lambda kv: (kv[1].shown, kv[0][3])
            ):
                far = _far(review, peer)
                nameable = s.proto in PROTOCOLS and s.port is not None
                hits: list[Cell] = []
                if far is not None and nameable:
                    hits, unread = _hits(review, grid, ns, me, peer, far, s)
                    refused += [{"workload": ref, "reason": why} for why in unread]
                shown = s.shown
                if state == "forwarded":
                    if hits:
                        for cell in hits:
                            used.setdefault(cell.index, []).append(s)
                        keep.append(s)
                    else:
                        if not nameable:
                            why = "forwarded, and a NetworkPolicy port cannot name it"
                        elif peer.kind == "entity":
                            why = (
                                "forwarded to a node, the API server or another Cilium entity: no selector names "
                                "it, and whether an ipBlock matches it depends on Cilium's policy-cidr-match-mode"
                            )
                        elif far is None:
                            why = "forwarded, and no NetworkPolicy selector names that peer"
                        else:
                            why = "forwarded, and no NetworkPolicy in the input allows it"
                        unexplained.append({"connection": shown, "why": why, "lastSeen": s.last})
                elif state == "denied":
                    if hits and peer.kind != "other":
                        unexplained.append(
                            {
                                "connection": shown,
                                "why": "dropped for policy, and the NetworkPolicies in the input allow it: a policy "
                                "that is not in the input decides",
                                "lastSeen": s.last,
                            }
                        )
                    else:
                        denied.append(f"{shown} ({s.count} record(s), last {s.last or 'no time'})")
                elif state.startswith("dropped:"):
                    reason = state.partition(":")[2]
                    otherwise[reason] = otherwise.get(reason, 0) + s.count
                    if (peer, _proto, _port, "forwarded") not in seen[ref, direction]:
                        meant.append(shown)
                else:
                    what = state.partition(":")[2]
                    why = "" if what == _ANSWER else "a verdict this does not read "
                    unexplained.append({"connection": shown, "why": f"{why}({what})" if why else what})
            for what, count in sorted(strange.get((ref, direction), {}).items()):
                unexplained.append({"connection": what, "why": f"{count} record(s) cannot be placed in a direction"})
            used_rows, never_rows, dns_unseen = [], [], []
            for cell in grid:
                through = used.get(cell.index)
                row: dict[str, Any] = {"path": cell_shown(cell, ns), "policy": cell.policy}
                if cell.at:
                    row["field"] = cell.at
                if through:
                    row["connections"] = len(through)
                    more = [] if cell.default else _also_allows(review, cell, ns, me, through)
                    if cell.default:
                        more = ["everything else: no NetworkPolicy isolates this direction"]
                    if more:
                        row["alsoAllows"] = more
                        tighten = True
                        cut.append(f"{direction}: {row['path']} is narrowed to what was seen ({'; '.join(more)})")
                    used_rows.append(row)
                elif _dns_ports(cell, review, ns):
                    row["kept"] = "DNS: kept in a proposal whether it was seen or not"
                    never_rows.append(row)
                    dns_unseen.append(cell)
                else:
                    never_rows.append(row)
                    tighten = True
                    cut.append(f"{direction}: {row['path']}")
            # A resolver kept on one of UDP and TCP is kept on the other too, where the policies allow it today: a
            # reply too long for UDP is asked again over TCP, rarely enough to miss a window (rt35 M2).
            twins: list[Seen] = []
            for s in keep if direction == "egress" else []:
                other_proto = {"UDP": "TCP", "TCP": "UDP"}.get(s.proto)
                if s.port not in network.DNS_PORTS or other_proto is None:
                    continue
                if any((k.peer, k.proto, k.port) == (s.peer, other_proto, s.port) for k in [*keep, *twins]):
                    continue
                twin = Seen(s.peer, other_proto, s.port)
                far = _far(review, s.peer)
                if far is not None and any(_matches(review, cell, ns, me, far, twin) for cell in grid):
                    twins.append(twin)
                    dns_twins.append(f"{twin.shown}: allowed today and kept beside {s.proto} {s.port}")
            # A used DNS cell is kept as the connections seen through it; an unseen one as the policy wrote it.
            kept[direction] = [*keep, *twins]
            dns_kept[direction] = dns_unseen
            block: dict[str, Any] = {
                "isolated": bool(policies),
                "policies": sorted(f"NetworkPolicy/{ns}/{p['metadata'].get('name', '')}" for p in policies),
            }
            _capped(block, "allowedAndUsed", used_rows)
            # The same paths under another name when the window was not witnessed: never "never seen" (doctrine).
            _capped(block, "allowedNeverSeen" if witnessed else "notObservedUnwitnessed", never_rows)
            _capped(block, "observedDenied", denied)
            _capped(block, "observedUnexplained", unexplained)
            block["droppedOtherwise"] = dict(sorted(otherwise.items()))
            block["fromOwnNode"] = own_node.get((ref, direction), 0)
            directions[direction] = block
            if meant:
                blocked.append(
                    f"{len(meant)} {direction} connection(s) were dropped for a reason that is no policy's and never "
                    f"passed ({meant[0]}): a policy that keeps what passed would close them"
                )
            if unexplained:
                blocked.append(
                    f"{len(unexplained)} {direction} connection(s) observed and not explained: a policy that keeps "
                    "only what the input explains would drop them"
                )
        entry["directions"] = directions
        proposal: dict[str, Any] = {"state": "not-proposed", "reasons": []}
        ident, why_ident = tripwires._identity(ref, site)
        scope, why_scope = (None, why_ident)
        if ident is not None:
            others = [(r, o) for r, o in review.named if r != ref and ref not in review.belongs[r]]
            scope, why_scope = tripwires._scope(ref, ident[0], ident[1], site, others)
        if site.spec.get("hostNetwork") is True:
            proposal["reasons"].append("its pods use the host network, which NetworkPolicy does not govern")
        elif not witnessed:
            proposal["reasons"].append(f"the window was not witnessed for it: nothing is tightened ({UNWITNESSED})")
        elif blocked:
            proposal["reasons"] += blocked
        elif ident is None or scope is None:
            proposal["reasons"].append(f"a policy scoped to it alone cannot be written: {why_scope}")
        elif not tighten:
            proposal = {"state": "no-change", "reasons": ["its policies allow what was observed and nothing else"]}
        else:
            spec: dict[str, Any] = {"podSelector": scope["podSelector"], "policyTypes": ["Ingress", "Egress"]}
            failed = ""
            kept_dns: list[str] = list(dns_twins)
            for direction in ("ingress", "egress"):
                rules, failed, unseen = _rules(review, ns, direction, kept[direction], dns_kept[direction])
                if rules is None:
                    break
                kept_dns += unseen
                spec[direction] = rules
            if failed:
                proposal["reasons"].append(f"a connection that was observed cannot be kept: {failed}")
            else:
                replaces = sorted(f"NetworkPolicy/{ns}/{p['metadata'].get('name', '')}" for p in selecting)
                began, ended = window if window is not None else ("", "")
                policy: dict[str, Any] = {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "NetworkPolicy",
                    "metadata": {
                        "name": _policy_name(ident[0], ident[2]),
                        "namespace": ns,
                        "annotations": {
                            f"{ANNOTATION}generated-by": f"kube-noob {__version__} posture netpol",
                            f"{ANNOTATION}input-digest": f"sha256:{digest}",
                            f"{ANNOTATION}window": f"{began} to {ended}",
                            f"{ANNOTATION}evidence": ", ".join(f"sha256:{log.sha256}" for log in logs),
                            f"{ANNOTATION}replaces": ", ".join(replaces) or "no NetworkPolicy",
                            f"{ANNOTATION}dry-run": DRY_RUN,
                        },
                    },
                    "spec": spec,
                }
                shared = sorted(
                    f"{pol} also selects {tripwires._safe(near)}"
                    for p in selecting
                    for pol in [f"NetworkPolicy/{ns}/{p['metadata'].get('name', '')}"]
                    for near, near_site in review.named
                    if near != ref
                    and not review.belongs[near]
                    and ap._ns(near_site.obj) == ns
                    and (ep := review.endpoint(near)) is not None
                    and netpol.selector_matches(p["spec"].get("podSelector"), ep.labels)
                )
                proposal = {
                    "state": "proposed",
                    "reasons": [],
                    "name": policy["metadata"]["name"],
                    "replaces": replaces,
                    "replacedAlsoSelect": shared[:MAX_LISTED],
                    "dnsKeptUnseen": kept_dns[:MAX_LISTED],
                    "wouldCut": cut[:MAX_LISTED],
                    "wouldCutWithheld": max(0, len(cut) - MAX_LISTED),
                    "policy": policy,
                }
                problems = validate_policy(policy)
                if problems:
                    raise KubeNoobError(f"a proposed policy failed its own validation, refused: {problems[0]}")
                proposals.append({"workload": ref, "policy": policy})
        entry["proposal"] = proposal
        workloads.append(entry)
    refused = [dict(t) for t in dict.fromkeys(tuple(sorted(r.items())) for r in refused)]
    incomplete = [w["workload"] for w in workloads if not w["witnessed"]]
    contradicted = [w["workload"] for w in workloads if any(d["observedUnexplained"] for d in w["directions"].values())]
    out: dict[str, Any] = {
        "schema": SCHEMA,
        "inputDigest": digest,
        "window": {
            "stated": window is not None,
            "start": window[0] if window else None,
            "end": window[1] if window else None,
        },
        "cni": cni,
        "assertions": {"flowsUnfiltered": unfiltered, "note": ASSERTION},
        "evidence": [
            {
                "path": log.path,
                "sha256": log.sha256,
                "lines": log.lines,
                "flows": len(log.records),
                "lossRecords": len(log.lost),
                "unread": log.unread,
            }
            for log in logs
        ],
        "flowsFromPodsNotReviewed": unplaced,
        "workloads": workloads,
        "refused": refused,
        "summary": {
            "reviewed": len(workloads),
            "witnessed": len(workloads) - len(incomplete),
            "unwitnessed": len(incomplete),
            "withUnexplained": len(contradicted),
            "proposed": len(proposals),
            "noChange": sum(1 for w in workloads if w["proposal"]["state"] == "no-change"),
            "allowedNeverSeen": sum(
                len(d.get("allowedNeverSeen", [])) + d.get("allowedNeverSeenWithheld", 0)
                for w in workloads
                for d in w["directions"].values()
            ),
        },
        "exitCode": 5 if incomplete or contradicted else 0,
        "applied": False,
        "note": NOTE,
    }
    return out


def proposals(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """The proposed policies of a report, with their workload, in the report's order."""
    return [
        {"workload": w["workload"], "proposal": w["proposal"]}
        for w in doc["workloads"]
        if w["proposal"]["state"] == "proposed"
    ]


# ------------------------------------------------------------------------------------------------- the file

_DNS_SUBDOMAIN = re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*\Z")


def _dns_name(port: dict[str, Any]) -> bool:
    """A port kept by name: only the DNS port of the input's own rule, written as that rule wrote it."""
    return isinstance(port.get("port"), str) and port["port"].startswith("dns")


def validate_policy(policy: dict[str, Any]) -> list[str]:
    """Why a proposed policy is not one this module may write; [] when it is. It is a networking.k8s.io/v1
    NetworkPolicy that isolates both directions, selects by matchLabels, and whose every peer is one exact address or
    a selector -- never a range wider than one address unless the input's own DNS rule wrote it."""
    out: list[str] = []
    meta, spec = policy.get("metadata") or {}, policy.get("spec") or {}
    if policy.get("apiVersion") != "networking.k8s.io/v1" or policy.get("kind") != "NetworkPolicy":
        out.append("not a networking.k8s.io/v1 NetworkPolicy")
    for key in ("name", "namespace"):
        value = meta.get(key)
        if not isinstance(value, str) or not _DNS_SUBDOMAIN.match(value) or len(value) > 253:
            out.append(f"metadata.{key} is not a Kubernetes name")
    if spec.get("policyTypes") != ["Ingress", "Egress"]:
        out.append("spec.policyTypes is not [Ingress, Egress]")
    labels = (spec.get("podSelector") or {}).get("matchLabels")
    if not isinstance(labels, dict) or not labels or set(spec.get("podSelector") or {}) != {"matchLabels"}:
        out.append("spec.podSelector is not a non-empty matchLabels")
    for direction in DIRECTIONS:
        rules = spec.get(direction)
        if not isinstance(rules, list):
            out.append(f"spec.{direction} is not a list")
            continue
        for i, rule in enumerate(rules):
            ports = rule.get("ports")
            if not ports or any(_port_problem(p) or not (_port_number(p.get("port")) or _dns_name(p)) for p in ports):
                out.append(f"spec.{direction}[{i}] does not name its ports by number")
            dns_only = all(p.get("port") in network.DNS_PORTS or _dns_name(p) for p in ports or [])
            peers = rule.get(_SIDE[direction])
            if peers is None:
                if not dns_only:
                    out.append(f"spec.{direction}[{i}] names no peer and is not a DNS rule")
                continue
            for peer in peers:
                if _peer_problem(peer):
                    out.append(f"spec.{direction}[{i}] has a peer that {_peer_problem(peer)}")
                elif "ipBlock" in peer and not dns_only:
                    net = ipaddress.ip_network(peer["ipBlock"]["cidr"], strict=False)
                    if net.num_addresses != 1:
                        out.append(f"spec.{direction}[{i}] has an ipBlock wider than one address")
                elif "ipBlock" not in peer and not dns_only and not (peer.get("podSelector") or {}).get("matchLabels"):
                    out.append(f"spec.{direction}[{i}] selects every pod of a namespace")
    return out


HEADER = (
    "kube-noob posture netpol: least-privilege NetworkPolicy proposals from observed traffic.\n"
    "NOTHING HERE HAS BEEN APPLIED. kube-noob never applies a policy and never contacts a cluster.\n"
    "Each policy keeps the connections a flow source showed forwarded in the window below, and the DNS the current\n"
    "policies allow. Everything else to and from the pods it selects is dropped once it is applied AND the policies\n"
    "it replaces are removed: NetworkPolicies add up, so beside them this one changes nothing.\n"
    "What breaks if the window missed rare traffic: anything that runs less often than the window is long -- a\n"
    "monthly job, a failover or disaster-recovery path, a certificate renewal, an incident-only debug route, a\n"
    "client that was idle -- was not seen, is not kept, and is dropped. Each policy lists what it cuts.\n"
    "What no flow file shows: an export filtered by several namespaces, pods or ports at once, by label or by\n"
    "identity (one filtered to a single namespace, pod or port, or to dropped records only, is refused as\n"
    "unwitnessed); an agent that restarted inside the window without a loss record; a pod that ran on another node\n"
    "before the creation time it was exported with; a policy that is not in the input. An export of forwarded\n"
    "records only shows no policy drop. Traffic from a pod's own node is always allowed and is not written.\n"
    "An address outside the cluster is pinned to the exact address observed: an endpoint whose addresses rotate\n"
    "(a SaaS API, a CDN, a load balancer) breaks when they do. A managed API server is never pinned.\n"
    "Dry-run first: kubectl apply --dry-run=server -f FILE, then kubectl diff -f FILE. A server dry run shows that\n"
    "the API server accepts the policy, not what the policy would drop: where the CNI has a policy audit mode\n"
    "(Cilium's policy-audit-mode), run under it first and read the would-be drops.\n"
)


def render_policies(doc: dict[str, Any]) -> str:
    """The proposals as one YAML stream, header first. Refused (KubeNoobError) unless the stream parses back to
    exactly the proposed policies and every string in it is quoted, as G525's enforcement file is."""
    from kube_noob import __version__

    chosen = proposals(doc)
    if not chosen:
        raise KubeNoobError("no policy was proposed, and an empty file must not read as a policy in place")
    comment = tripwires._comment
    window = doc["window"]
    out = [
        comment(HEADER),
        comment(f"Window: {window['start']} to {window['end']} (stated; witnessed per workload, below)."),
        comment(f"Generated by kube-noob {__version__} from input sha256:{doc['inputDigest']}."),
        comment(
            "Operator assertion (--flows-unfiltered), not evidence: the flow export was made with no hubble observe "
            "filter. No file shows that. If it is wrong, the paths cut below were not unused, only unexported."
        ),
    ]
    out += [
        comment(
            f"Evidence: {tripwires._safe(str(e['path']))} sha256:{e['sha256']} ({e['flows']} flow record(s), "
            f"{e['lossRecords']} loss record(s), {e['unread']} line(s) not read)"
        )
        for e in doc["evidence"]
    ]
    for w in doc["workloads"]:
        if w["proposal"]["state"] != "proposed":
            reasons = "; ".join(w["proposal"]["reasons"][:3])
            out.append(
                comment(f"No policy for {tripwires._safe(w['workload'])} ({w['proposal']['state']}): {reasons}.")
            )
    for item in chosen:
        p = item["proposal"]
        policy = p["policy"]
        lines = [
            f"Policy {policy['metadata']['name']} in namespace {policy['metadata']['namespace']}, for "
            f"{item['workload']}.",
            "replaces: " + (", ".join(p["replaces"]) or "no NetworkPolicy (none selects it today)"),
            *(f"  shared: {s}: removing it changes that workload too" for s in p["replacedAlsoSelect"]),
            *(f"DNS kept though not seen in the window: {d}" for d in p["dnsKeptUnseen"]),
            "cuts (allowed today, not seen in the window):",
            *(f"  {c}" for c in p["wouldCut"]),
            *([f"  and {p['wouldCutWithheld']} more"] if p["wouldCutWithheld"] else []),
        ]
        out.append(
            "---\n"
            + comment("\n".join(lines))
            + yaml.dump(policy, Dumper=tripwires._PolicyDumper, sort_keys=False, default_flow_style=False, width=4096)
        )
    text = "".join(out)
    holds_only_the_policies(text, [item["proposal"]["policy"] for item in chosen])
    return text


def holds_only_the_policies(text: str, expected: list[dict[str, Any]]) -> None:
    """The last word on the file: it parses to exactly the proposed policies, in order, every one a NetworkPolicy that
    passes `validate_policy`, with every string quoted -- whatever any comment or header wrote around them."""
    try:
        parsed = [d for d in sanitize.safe_load_all_bounded(text) if d is not None]
    except (yaml.YAMLError, sanitize.YamlTooDeep) as exc:
        why = sanitize.yaml_problem(exc)
        raise KubeNoobError(f"the proposed policy file does not parse back, refused: {why}") from None
    if parsed != expected or any(not isinstance(d, dict) or validate_policy(d) for d in parsed):
        raise KubeNoobError(
            "the proposed policy file does not hold exactly the proposed policies, refused: "
            f"{len(parsed)} document(s) where {len(expected)} NetworkPolicy were proposed"
        )
    nodes = [n for n in yaml.compose_all(text) if n is not None]
    for node, policy in zip(nodes, expected, strict=True):
        why = tripwires._typed_as_written(node, policy, "")
        if why:
            raise KubeNoobError(f"the proposed policy file would not load as written under YAML 1.1, refused: {why}")


# ------------------------------------------------------------------------------------------------- the text view


def render_text(doc: dict[str, Any], written: str | None = None) -> list[str]:
    window = doc["window"]
    out = [
        "Observed traffic against NetworkPolicy (posture netpol)",
        f"window: {window['start']} to {window['end']}" if window["stated"] else "window: not stated",
        "flow export asserted unfiltered by the operator (--flows-unfiltered): an assertion, not evidence"
        if doc["assertions"]["flowsUnfiltered"]
        else NOT_ASSERTED,
    ]
    for e in doc["evidence"]:
        out.append(
            f"evidence: {e['path']} sha256:{e['sha256']} -- {e['flows']} flow record(s), {e['lossRecords']} loss "
            f"record(s), {e['unread']} line(s) not read"
        )
    if not doc["evidence"]:
        out.append("evidence: no flow file was given")
    summary = doc["summary"]
    out.append(
        f"{summary['reviewed']} workload(s) reviewed: {summary['witnessed']} over a witnessed window, "
        f"{summary['unwitnessed']} not; {summary['proposed']} policy proposal(s), {summary['noChange']} need no change"
    )
    for w in doc["workloads"]:
        out.append("")
        out.append(f"{w['workload']}")
        if w["witnessed"]:
            out.append(f"  window witnessed on node(s) {', '.join(w['nodes'])}")
        else:
            out.append("  window NOT witnessed -- nothing below is 'never seen', and nothing is tightened:")
            out += [f"    - {why}" for why in w["unwitnessed"]]
            if w["unwitnessedWithheld"]:
                out.append(f"    and {w['unwitnessedWithheld']} more")
        for direction in DIRECTIONS:
            d = w["directions"][direction]
            policies = ", ".join(d["policies"]) or "no NetworkPolicy selects it (everything allowed)"
            out.append(f"  {direction}: {policies}")
            for row in d["allowedAndUsed"]:
                more = f" -- also allows: {'; '.join(row['alsoAllows'])}" if row.get("alsoAllows") else ""
                out.append(f"    allowed and used: {row['path']} ({row['connections']} connection(s)){more}")
            for key, label in (("allowedNeverSeen", "allowed, never seen"), ("notObservedUnwitnessed", UNWITNESSED)):
                for row in d.get(key, []):
                    kept = f" -- {row['kept']}" if row.get("kept") else ""
                    out.append(f"    {label}: {row['path']}{kept}")
                if d.get(f"{key}Withheld"):
                    out.append(f"    {label}: and {d[f'{key}Withheld']} more")
            for row in d["observedDenied"]:
                out.append(f"    observed and denied: {row}")
            for row in d["observedUnexplained"]:
                out.append(f"    observed and unexplained: {row['connection']} -- {row['why']}")
            for key in ("allowedAndUsed", "observedDenied", "observedUnexplained"):
                if d[f"{key}Withheld"]:
                    out.append(f"    ({d[f'{key}Withheld']} more under {key})")
            for reason, count in d["droppedOtherwise"].items():
                out.append(f"    dropped by the dataplane, not by policy: {count} record(s) ({reason})")
            if d["fromOwnNode"]:
                out.append(
                    f"    from the pod's own node (always allowed, not a policy's): {d['fromOwnNode']} record(s)"
                )
        p = w["proposal"]
        if p["state"] == "proposed":
            out.append(f"  proposal: NetworkPolicy {p['name']} (replaces {', '.join(p['replaces']) or 'none'})")
        else:
            out.append(f"  proposal: {p['state']} -- {'; '.join(p['reasons'])}")
    out.append("")
    if written:
        out.append(f"proposals written to {written}; {NOTE}. Dry-run first: {DRY_RUN}")
    elif summary["proposed"]:
        out.append(f"{summary['proposed']} proposal(s) not written: give --write-policy FILE. {NOTE}")
    else:
        out.append(f"no policy was proposed, and no file was written. {NOTE}")
    return out
