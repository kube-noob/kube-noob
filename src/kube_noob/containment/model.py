"""The containment verdict model: paths as edges with their evidence, and a four-state verdict (G468).

A workload is contained when every path from code running in its pods to something outside its declared boundary
has been followed and none leads out. Each path is an `Edge`: where it starts and ends, how (`relation`), whether
the evidence shows it (`state`), where that evidence was read (`source`), the semantics it was judged by (`basis`)
and the assumptions it rests on. The checks that find edges live elsewhere; this module only decides.

Four states, worst first:

- ``not-contained``: an edge holds -- a path out is proven. Exit 1: the configuration is the work.
- ``contradicted``: two readings of one edge disagree and leave it open (one says absent, another undetermined).
  Exit 5.
- ``undetermined``: an edge was not followed, an assumption was not accepted, an objective was not evaluated, or
  an objective produced no edges at all. Exit 5: evidence is the work.
- ``contained``: every required objective was evaluated and every edge is absent under accepted assumptions.
  Exit 0.

Rules the tests hold this module to:

- An absence is never a pass. No objectives, a missing required objective and an objective with no edges are each
  undetermined; an assumption the caller did not accept turns an absent edge undetermined.
- A path seen once is a path. Edges are grouped by id across ALL objectives before anything is decided, so a path
  one objective -- even the evidence-only RC-6 -- shows to hold is not-contained in every objective that names it,
  and the disagreement is recorded as a contradiction.
- A contradiction is a disagreement between readings (holds, absent, undetermined), judged before assumptions are
  applied: an unaccepted assumption is reported as an assumption, not as a disagreement.
- An assumption never softens an edge that holds.
- Unrecognised input is refused rather than read: an unknown state, relation, source kind or objective id, an empty
  field, an empty assumption, or a string where a sequence belongs.
"""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from kube_noob.sanitize import loads_bounded

STATES: tuple[str, ...] = ("not-contained", "contradicted", "undetermined", "contained")
"""Verdict states, worst first."""

EDGE_STATES = frozenset({"holds", "absent", "undetermined"})

RELATIONS = frozenset(
    {
        "runs-as",  # a workload runs as a ServiceAccount
        "holds-token",  # a pod can present a credential for an identity
        "can",  # an identity holds an API right
        "reaches",  # a pod can open a connection to a destination
        "escapes-to-node",  # a pod spec gives the node away
        "admitted-by",  # an object got past an admission control
        "writable-by",  # a guardrail can be changed by an identity
        "relays-to",  # a destination forwards on (a DNS resolver, a proxy)
    }
)

SOURCE_KINDS = frozenset({"manifest", "live", "export"})

REQUIRED_OBJECTIVES: tuple[str, ...] = ("RC-1", "RC-2", "RC-3", "RC-4", "RC-5")
"""The objectives every verdict needs."""

KNOWN_OBJECTIVES: tuple[str, ...] = (*REQUIRED_OBJECTIVES, "RC-6", "RC-7", "RC-8")
"""Every objective id this model accepts. A misspelt id is refused, never read as a new deciding objective."""

EVIDENCE_ONLY = frozenset({"RC-6"})
"""Objectives whose own state never decides the verdict: a sensor that would notice an escape does not make the
configuration contain one. Their edges still count as readings of a path (a path RC-6 saw is a path)."""

EXIT_CODES: dict[str, int] = {"contained": 0, "not-contained": 1, "contradicted": 5, "undetermined": 5}


def worst(states: Iterable[str]) -> str:
    """The worst of some verdict states. Callers never pass an empty list: emptiness is decided before this."""
    ranked = [STATES.index(s) for s in states]
    if not ranked:
        raise ValueError("worst() of no states: an empty set of readings is undetermined, decide that first")
    return STATES[min(ranked)]


def _text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} must be a non-empty string, got {value!r}")
    return value


def _names(value: object, what: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise TypeError(f"{what} must be a sequence of names, not {type(value).__name__}")
    return tuple(sorted({_text(v, what) for v in value}))


@dataclass(frozen=True)
class Source:
    """Where an edge was read: a manifest, a live read or an export, the input's digest and a pointer into it."""

    kind: str
    input_digest: str
    locator: str

    def __post_init__(self) -> None:
        if self.kind not in SOURCE_KINDS:
            raise ValueError(f"source kind {self.kind!r} is not one of {sorted(SOURCE_KINDS)}")
        _text(self.input_digest, "source input_digest")
        _text(self.locator, "source locator")

    def as_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "inputDigest": self.input_digest, "locator": self.locator}


@dataclass(frozen=True)
class Edge:
    """One path step and the evidence for it. ``id`` names the path, not the evidence: two readings of the same
    path give two edges with one id, which is how a disagreement is found. Ports, protocols and scopes belong in
    ``dst`` so that two different paths never share an id."""

    src: str
    dst: str
    relation: str
    state: str
    source: Source
    basis: str
    assumptions: tuple[str, ...] = ()
    collected_at: str = ""

    def __post_init__(self) -> None:
        if self.state not in EDGE_STATES:
            raise ValueError(f"edge state {self.state!r} is not one of {sorted(EDGE_STATES)}")
        if self.relation not in RELATIONS:
            raise ValueError(f"edge relation {self.relation!r} is not one of {sorted(RELATIONS)}")
        if not isinstance(self.source, Source):
            raise TypeError("edge source must be a Source")
        _text(self.src, "edge src")
        _text(self.dst, "edge dst")
        _text(self.basis, "edge basis")
        object.__setattr__(self, "assumptions", _names(self.assumptions, "edge assumptions"))

    @functools.cached_property
    def id(self) -> str:
        path = json.dumps([self.src, self.relation, self.dst], separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(path.encode()).hexdigest()

    @property
    def label(self) -> str:
        return f"{self.src} {self.relation} {self.dst}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "from": self.src,
            "to": self.dst,
            "relation": self.relation,
            "state": self.state,
            "source": self.source.as_dict(),
            "basis": self.basis,
            "assumptions": list(self.assumptions),
            "collectedAt": self.collected_at,
        }


@dataclass(frozen=True)
class Absence:
    """A path class a reader decided closed, named as the edge that holds when it is open (G526). Not an edge: it is
    written as one only for a path `--since` was asked to compare and only where nothing read about the workload --
    evidence included -- leaves the objective open (`assess._absences`). ``group`` names the guard it needs beyond
    that: ``in-pod`` (RC-1 and RC-7 decided together), ``rights`` or ``no-token`` (closed only while no evidence shows
    a credential of the pod in use)."""

    objectives: tuple[str, ...]
    relation: str
    dst: str
    locator: str
    basis: str
    group: str
    assumptions: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObjectiveResult:
    """What one objective's check found: the edges it followed, and the paths it knows it did not follow. Any
    iterable of edges is read once, here, so a generator is neither empty to one reader and full to another."""

    objective: str
    edges: tuple[Edge, ...] = ()
    unfollowed: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _text(self.objective, "objective id")
        if isinstance(self.edges, (str, bytes)) or not isinstance(self.edges, Iterable):
            raise TypeError("objective edges must be a sequence of Edge")
        edges = tuple(self.edges)
        if not all(isinstance(e, Edge) for e in edges):
            raise TypeError("objective edges must be Edge objects")
        object.__setattr__(self, "edges", edges)
        object.__setattr__(self, "unfollowed", _names(self.unfollowed, "objective unfollowed"))


@dataclass(frozen=True)
class Verdict:
    state: str
    objectives: tuple[tuple[str, str], ...]
    reasons: tuple[str, ...]
    contradictions: tuple[tuple[tuple[str, Any], ...], ...]
    assumptions_accepted: tuple[str, ...]
    assumptions_open: tuple[str, ...]
    edges: tuple[str, ...]
    """Each edge as canonical JSON, so the verdict holds no mutable object."""

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.state]

    @property
    def objective_states(self) -> dict[str, str]:
        return dict(self.objectives)

    def as_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.state,
            "exitCode": self.exit_code,
            "objectives": dict(self.objectives),
            "reasons": list(self.reasons),
            "contradictions": [
                {k: (list(v) if isinstance(v, tuple) else v) for k, v in c} for c in self.contradictions
            ],
            "assumptions": {"accepted": list(self.assumptions_accepted), "open": list(self.assumptions_open)},
            "edges": [loads_bounded(e) for e in self.edges],
        }


@dataclass(frozen=True)
class _Reading:
    state: str
    reason: str
    contradiction: tuple[tuple[str, Any], ...] | None


def _read_path(members: list[tuple[str, Edge]], accepted: frozenset[str]) -> _Reading:
    """One path's state from every reading of it, in every objective."""
    label = members[0][1].label
    raw = sorted({e.state for _, e in members})
    conflict = None
    if len(raw) > 1:
        conflict = (
            ("edge", members[0][1].id),
            ("objectives", tuple(sorted({o for o, _ in members}))),
            ("path", label),
            ("states", tuple(raw)),
        )
    if "holds" in raw:
        return _Reading("not-contained", f"path out: {label}", conflict)
    if len(raw) > 1:
        return _Reading("contradicted", f"readings disagree about {label}", conflict)
    if raw == ["undetermined"]:
        return _Reading("undetermined", f"not determined: {label}", None)
    missing = sorted({a for _, e in members for a in e.assumptions} - accepted)
    if missing:
        return _Reading(
            "undetermined", f"not determined: {label} (assumption not accepted: {', '.join(missing)})", None
        )
    return _Reading("contained", "", None)


def decide(results: Iterable[ObjectiveResult], *, accepted: Iterable[str]) -> Verdict:
    """One verdict from the objectives' results under the assumptions the caller accepted."""
    if isinstance(accepted, (str, bytes)):
        raise TypeError("accepted must be a set of assumption names, not a string")
    accepted_set = frozenset(_text(a, "accepted assumption") for a in accepted)
    by_objective: dict[str, ObjectiveResult] = {}
    for r in results:
        if not isinstance(r, ObjectiveResult):
            raise TypeError("results must be ObjectiveResult objects")
        if r.objective not in KNOWN_OBJECTIVES:
            raise ValueError(f"objective {r.objective!r} is not one of {list(KNOWN_OBJECTIVES)}")
        if r.objective in by_objective:
            raise ValueError(f"objective {r.objective} was given twice")
        by_objective[r.objective] = r

    paths: dict[str, list[tuple[str, Edge]]] = {}
    for oid, r in by_objective.items():
        for e in r.edges:
            paths.setdefault(e.id, []).append((oid, e))
    readings = {eid: _read_path(members, accepted_set) for eid, members in paths.items()}

    objectives: dict[str, str] = {}
    reasons: list[str] = []
    for oid in sorted(by_objective):
        r = by_objective[oid]
        states: list[str] = []
        if not r.edges:
            states.append("undetermined")
            reasons.append(f"{oid}: no path was followed, so nothing shows the boundary holds")
        for path in r.unfollowed:
            states.append("undetermined")
            reasons.append(f"{oid}: path not followed: {path}")
        for eid in sorted({e.id for e in r.edges}):
            reading = readings[eid]
            states.append(reading.state)
            if reading.reason:
                reasons.append(f"{oid}: {reading.reason}")
        objectives[oid] = worst(states)
    for oid in REQUIRED_OBJECTIVES:
        if oid not in by_objective:
            objectives[oid] = "undetermined"
            reasons.append(f"{oid}: not evaluated")

    deciding = [o for o in objectives if o not in EVIDENCE_ONLY]
    used = {a for o in deciding if o in by_objective for e in by_objective[o].edges for a in e.assumptions}
    edges = sorted(
        json.dumps({**e.as_dict(), "objective": oid}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        for oid, r in by_objective.items()
        for e in r.edges
    )
    conflicts = [readings[eid].contradiction for eid in sorted(readings)]
    return Verdict(
        state=worst(objectives[o] for o in deciding),
        objectives=tuple(sorted(objectives.items())),
        reasons=tuple(reasons),
        contradictions=tuple(c for c in conflicts if c is not None),
        assumptions_accepted=tuple(sorted(used & accepted_set)),
        assumptions_open=tuple(sorted(used - accepted_set)),
        edges=tuple(edges),
    )
