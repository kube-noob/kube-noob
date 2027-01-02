"""Who talks to whom, held to what was usual, as StackRox's network baseline has it (G727).

StackRox learns the peers of each workload for an hour, and alerts on a flow past them once somebody locks what it
learned. Here an earlier export of Hubble's flows is that lock. A peer is a direction, what is at the other end, the
server's port and the protocol (``pkg/networkgraph/networkbaseline``): another workload, one of the addresses inside
that nobody knows, or the internet, which is one peer however many addresses it has.

A workload that the earlier export never shows has no baseline. StackRox lets everything pass there. Here it is not
determined.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from kube_noob import rhacs_engine as eng
from kube_noob import sanitize
from kube_noob.containment import enums, observed

Obj = dict[str, Any]
#: kind and name of the workload a pod belongs to, or two empty texts
Owner = Callable[[str, str], tuple[str, str]]

DEPLOYMENT, INTERNET, INTERNAL, SERVICE = "workload", "internet", "internal", "service"
MAX_FLOWS = 500_000
_LOW = 32768  # StackRox takes a UDP port from here on for a client's, where nothing says which end asked


@dataclass(frozen=True)
class Entity:
    type: str
    namespace: str = ""
    kind: str = ""
    name: str = ""
    pod: str = field(default="", compare=False)

    @property
    def said(self) -> str:
        if self.type == INTERNET:
            return "the internet"
        if self.type == INTERNAL:
            return "an address inside that no pod has"
        if self.type == SERVICE:
            return f"Service/{self.name} in {self.namespace}"
        return f"{self.kind}/{self.name} in {self.namespace}"


#: (ingress, the other end, the server's port, the protocol)
Peer = tuple[bool, Entity, int, str]


@dataclass(frozen=True)
class Flow:
    client: Entity
    server: Entity
    port: int
    protocol: str

    @property
    def said(self) -> str:
        return f"{self.client.said} to {self.server.said}, {self.port}/{self.protocol}"


@dataclass
class Seen:
    #: How often, and when first and last
    flows: dict[Flow, tuple[int, str, str]] = field(default_factory=dict)
    unread: int = 0
    lost: int = 0
    #: Flows of a pod whose workload neither Hubble nor the files name
    homeless: int = 0
    #: Records that do not say whether the flow went through
    undecided: int = 0
    #: Records that do not say which end asked, where nothing else in the export does
    undirected: int = 0
    more: int = 0

    def add(self, flow: Flow, at: str, count: int = 1) -> None:
        old = self.flows.get(flow)
        if old is None and len(self.flows) >= MAX_FLOWS:
            self.more += 1
            return
        n, first, last = old or (0, at, at)
        self.flows[flow] = (n + count, min(first, at), max(last, at))


def _workload(side: Any) -> tuple[str, str]:
    held = side.get("workloads") if isinstance(side, dict) else None
    first = held[0] if isinstance(held, list) and held and isinstance(held[0], dict) else {}
    kind, name = first.get("kind"), first.get("name")
    return (kind, name) if isinstance(kind, str) and isinstance(name, str) and kind and name else ("", "")


def _entity(end: observed.End, side: Any, owner: Owner, service: Any) -> Entity | str:
    """What is at this end: an entity, or why it is none.

    Hubble names the Service where a flow was seen before its address became a pod's. StackRox puts the workloads of
    the Service there. Which of them it was is not told, so the Service is the peer, and another one is another."""
    if end.pod and end.ns:
        kind, name = owner(end.ns, end.pod)
        if not name:
            kind, name = _workload(side)
        return Entity(DEPLOYMENT, end.ns, kind, name, end.pod) if name else "homeless"
    named, space = (service.get("name"), service.get("namespace")) if isinstance(service, dict) else ("", "")
    if isinstance(named, str) and isinstance(space, str) and named and space:
        return Entity(SERVICE, space, "Service", named)
    if "reserved:world" in end.labels:
        return Entity(INTERNET)
    if any(x.startswith("reserved:") for x in end.labels):
        return Entity(INTERNAL)  # A node, the API server, a health check: StackRox knows such an address by no name
    try:
        ip = ipaddress.ip_address(end.ip)
    except ValueError:
        return "unread"
    if ip.is_loopback:
        return "loopback"
    return Entity(INTERNET if ip.is_global else INTERNAL)


def read(lines: Iterable[str], owner: Owner) -> Seen:
    """The flows of ``hubble observe -o json`` that went through, each told from the end that asked."""
    from kube_noob import limits

    out = Seen()
    servers: set[tuple[Entity, int, str]] = set()
    unsure: dict[tuple[Entity, int, Entity, int, str], tuple[int, str, str]] = {}
    for line in limits.timed_lines(lines, "reading the flows"):
        text = line.strip()
        if not text:
            continue
        try:
            body = sanitize.loads_bounded(text)
        except (ValueError, RecursionError):
            out.unread += 1
            continue
        found = observed._record(body) if isinstance(body, dict) else False
        if isinstance(found, observed.Lost):
            out.lost += 1
            continue
        if found is None:
            continue
        if not isinstance(found, observed.Record):
            out.unread += 1
            continue
        word = enums.HUBBLE_VERDICT.decide(found.verdict)
        if word in (enums.STOPPED, enums.NOT_A_VERDICT):
            continue
        if word != enums.THROUGH:
            out.undecided += 1
            continue
        if found.proto not in ("TCP", "UDP"):
            continue  # StackRox keeps no other
        flow = body["flow"]
        ends = (_entity(found.src, flow.get("source"), owner, flow.get("source_service")),
                _entity(found.dst, flow.get("destination"), owner, flow.get("destination_service")))  # fmt: skip
        port, other = found.port, found.sport
        back: bool | None = found.reply
        if not isinstance(flow.get("is_reply"), bool) and port is not None and other is not None:
            back = _asked_back(flow, found.proto, port, other)
        if back:
            ends, port = (ends[1], ends[0]), other
        if port is None:
            out.unread += 1
            continue
        client, server = ends
        if isinstance(client, str) or isinstance(server, str):
            why = {client, server}
            out.homeless += "homeless" in why
            out.unread += "unread" in why and "homeless" not in why
            continue
        if DEPLOYMENT not in (client.type, server.type):
            continue
        if back is None and other is not None:
            key = (client, other, server, port, found.proto)
            n, first, last = unsure.get(key, (0, found.at, found.at))
            if n or len(unsure) < MAX_FLOWS:
                unsure[key] = (n + 1, min(first, found.at), max(last, found.at))
            else:
                out.more += 1
            continue
        servers.add((server, port, found.proto))
        out.add(Flow(client, server, port, found.proto), found.at)
    for (source, sport, target, dport, proto), (n, first, last) in unsure.items():
        # A port that somebody else in the export asked is a server's
        here, there = (source, sport, proto) in servers, (target, dport, proto) in servers
        if here == there:
            out.undirected += n
            continue
        known = Flow(source, target, dport, proto) if there else Flow(target, source, sport, proto)
        out.add(known, first, n)
        out.add(known, last, 0)
    return out


def _asked_back(flow: Obj, protocol: str, port: int, other: int) -> bool | None:
    """Whether a record without ``is_reply`` is an answer: by the flags that open a connection, or for UDP by the
    ports, as StackRox guesses it there (``processConnection``)."""
    l4 = flow.get("l4")
    tcp = l4.get("TCP") if isinstance(l4, dict) else None
    flags = tcp.get("flags") if isinstance(tcp, dict) else None
    if isinstance(flags, dict) and flags.get("SYN") is True:
        return flags.get("ACK") is True
    if protocol == "UDP" and (port >= _LOW) != (other >= _LOW):
        return port >= _LOW
    return None


def baselines(seen: Seen) -> dict[Entity, set[Peer]]:
    """The peers of each workload: one flow makes one in the baseline of each end that is a workload."""
    out: dict[Entity, set[Peer]] = {}
    for f in seen.flows:
        if f.client.type == DEPLOYMENT:
            out.setdefault(f.client, set()).add((False, f.server, f.port, f.protocol))
        if f.server.type == DEPLOYMENT:
            out.setdefault(f.server, set()).add((True, f.client, f.port, f.protocol))
    return out


def unusual(flow: Flow, known: Mapping[Entity, set[Peer]] | None) -> bool | eng.Unseen:
    """``IsOutsideLockedBaseline``: whether one end that is a workload does not have the other as a peer.

    It is the flow that is unusual, and StackRox asks the policies about both of its ends: a workload without a
    baseline is told of as well, where it talks to one that has one."""
    if known is None:
        return eng.Unseen("whom the workload used to talk to (--learned-flows, an earlier export)")
    open_end: list[str] = []
    for mine, other, ingress in ((flow.client, flow.server, False), (flow.server, flow.client, True)):
        if mine.type != DEPLOYMENT:
            continue
        peers = known.get(mine)
        if peers is None:
            open_end.append(mine.said)
        elif (ingress, other, flow.port, flow.protocol) not in peers:
            return True
    return eng.Unseen(f"the earlier flows hold nothing of {' and of '.join(open_end)}") if open_end else False
