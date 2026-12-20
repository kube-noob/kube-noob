"""One containment verdict per workload, and one for the bundle (G474): the readers wired to the model.

For every pod spec in the input -- the same sites `posture` reads, owned Pods on their own -- RC-1 and RC-7 come from
`containment.inpod`, RC-2 and RC-3 from `containment.identity`, RC-4 from `containment.network`, RC-5 from
`containment.identity` (guardrail writes) and `containment.admission` (what may rewrite the pod after review), and
`model.decide` turns them into contained, not-contained, contradicted or undetermined under the assumptions the
profile accepts. Two readers that report one objective are merged into one result, so a path either reads counts. A
required objective no reader reports is "not evaluated", which is undetermined.

The bundle takes its worst workload. An input with no workload in it, or with an object the scan refused or could
not read, is undetermined unless a proven path out already decides it: nothing followed is not nothing found.

Each workload carries a ledger, the shape the report is read in:
- ``cut``: every path out, with the field it rests on -- change that field and the path is gone;
- ``accept``: assumptions an absent edge rests on that the profile has not accepted;
- ``supply``: edges nobody could decide from this input, with the reason.
"""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Container, Mapping
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import limits
from kube_noob.containment import admission, chains, identity, inpod, network, peers, runtime
from kube_noob.containment.cloud import CloudLog
from kube_noob.containment.model import (
    EXIT_CODES,
    REQUIRED_OBJECTIVES,
    Absence,
    Edge,
    ObjectiveResult,
    Source,
    decide,
    worst,
)
from kube_noob.containment.profile import Profile
from kube_noob.containment.sensors import SensorLog
from kube_noob.errors import ConfigError

SCHEMA = "kube-noob/containment v1"
#: How many entries each ledger list carries before it says how many more there are.
LEDGER_CAP = 50


def _ledger(edges: list[dict[str, Any]], accepted: frozenset[str]) -> dict[str, Any]:
    cut: list[dict[str, Any]] = []
    supply: list[dict[str, str]] = []
    accept: set[str] = set()
    seen: set[str] = set()
    for e in edges:
        # One path is one entry, however many objectives it was read under (RC-2 and RC-3 share many).
        if e["id"] in seen:
            continue
        seen.add(e["id"])
        if e["state"] == "holds":
            cut.append({"path": e["to"], "field": e["source"]["locator"]})
        elif e["state"] == "undetermined":
            supply.append({"path": e["to"], "field": e["source"]["locator"]})
        else:
            accept |= set(e["assumptions"]) - accepted
    # The change that closes the most paths first (G504): one field read by several paths -- a hostPath feeding three,
    # a binding granting four rights -- is worth more than one path's own fix. Then, as before, the pod's own fields
    # (the cheapest change), then rights, then the network. `closes` counts this workload's proven paths that name the
    # same field; it never says the fix is enough, only how many listed paths it is the change for.
    closes: dict[str, int] = {}
    for c in cut:
        closes[c["field"]] = closes.get(c["field"], 0) + 1
    for c in cut:
        c["closes"] = closes[c["field"]]
    cut.sort(
        key=lambda c: (
            -c["closes"],
            0 if c["path"].startswith(("in-pod:", "node:")) else 1 if c["path"].startswith("capability:") else 2,
            c["path"],
        )
    )
    out: dict[str, Any] = {"cut": cut[:LEDGER_CAP], "accept": sorted(accept), "supply": supply[:LEDGER_CAP]}
    if len(cut) > LEDGER_CAP:
        out["cutWithheld"] = len(cut) - LEDGER_CAP
    if len(supply) > LEDGER_CAP:
        out["supplyWithheld"] = len(supply) - LEDGER_CAP
    return out


#: Namespaced kinds the verdict rests on: one with no namespace may land beside any workload.
_PLACED = {
    "Role": ("RC-2", "RC-3", "RC-5"),
    "RoleBinding": ("RC-2", "RC-3", "RC-5"),
    "ServiceAccount": ("RC-2", "RC-3", "RC-5"),
    "NetworkPolicy": ("RC-4",),
}
#: Kinds of which the API keeps one per name: two different ones in the input leave which of them is real unknown.
_ONE_PER_NAME = {**_PLACED, "ClusterRole": _PLACED["Role"], "ClusterRoleBinding": _PLACED["Role"]}


def _unsettled(data: list[dict[str, Any]]) -> dict[str, list[str]]:
    """objective -> why no workload's reading of it is settled: an object with no namespace, two different objects of
    one name, a NetworkPolicy in a group no supported API server serves (G478)."""
    out: dict[str, list[str]] = {}
    seen: dict[tuple[str, str, str], str] = {}
    for d in data:
        kind, meta = str(d.get("kind")), d.get("metadata")
        meta = meta if isinstance(meta, dict) else {}
        name, ns = str(meta.get("name")), str(meta.get("namespace") or "")
        if kind in _PLACED and not ns:
            for o in _PLACED[kind]:
                out.setdefault(o, []).append(
                    f"{kind}/{name} names no namespace, so which pods it applies to is not known"
                )
        if kind == "NetworkPolicy" and str(d.get("apiVersion")) in {"extensions/v1beta1"}:
            out.setdefault("RC-4", []).append(
                f"{kind}/{name} is in {d['apiVersion']}, which no supported cluster serves"
            )
        if kind in _ONE_PER_NAME:
            form = ap._canonical_form(d)
            if seen.setdefault((kind, ns, name), form) != form:
                for o in _ONE_PER_NAME[kind]:
                    out.setdefault(o, []).append(
                        f"two different objects are named {kind}/{ns}/{name}; a cluster keeps one"
                    )
    return out


def _get_path(d: Any, *keys: str) -> Any:
    for k in keys:
        d = d.get(k) if isinstance(d, dict) else None
    return d


def _associated(data: list[dict[str, Any]]) -> frozenset[tuple[str, str]]:
    """(namespace, ServiceAccount) of each EKS PodIdentityAssociation in the input."""
    out: set[tuple[str, str]] = set()
    for d in data:
        spec = d.get("spec")
        if d.get("kind") == "PodIdentityAssociation" and isinstance(spec, dict):
            out.add((str(spec.get("namespace")), str(spec.get("serviceAccount"))))
    return frozenset(out)


def assess_documents(
    docs: list[Any],
    prof: Profile,
    *,
    input_digest: str,
    log: runtime.Log | None = None,
    sensors: SensorLog | None = None,
    cloud: CloudLog | None = None,
    clusters: tuple[str, ...] = (),
    keep_edges: bool = False,
    evidence: dict[str, Any] | None = None,
    images: list[Any] | None = None,
    withhold: dict[str, str] | None = None,
    canary: str | None = None,
    collected_at: str | None = None,
    close: Mapping[str, Container[tuple[str, str]]] | None = None,
    accept_unproven: bool = False,
) -> dict[str, Any]:
    """The containment report for parsed documents (a document that is not an object makes it undetermined). ``log``:
    the API audit log since the input was collected, which can only take a verdict away. ``canary``: the nonce of the
    positive control to look for in ``sensors`` (G513); one from before ``collected_at`` does not count. ``close``:
    workload -> the (objective, `compare.path_key`) of each path a previous review proved, which `--since` compares;
    each one this run reads closed gets an absent edge (G526). Give it with ``keep_edges``. ``accept_unproven``: also
    say what the report would read if the unproven evidence were trusted -- beside the verdict, never as it (G531)."""
    # The one place an accepted assumption is set aside: ``withhold`` names those the input itself cannot support
    # (a namespace-scoped collection and rbac-input-complete, rt22 H3), with the reason the report states. Every edge
    # resting on one is then undetermined, as if nobody had accepted it.
    withheld = [{"assumption": k, "reason": v} for k, v in sorted((withhold or {}).items()) if k in prof.accepted]
    if withheld:
        prof = dataclasses.replace(prof, accepted=prof.accepted - {w["assumption"] for w in withheld})
    since: Any = None
    exempted = 0
    if canary is not None:
        from kube_noob.containment import canary as canary_module

        canary_module.check(canary)
        if sensors is None:
            raise ConfigError(
                "a canary is looked for in the sensor's output (--sensor-events); give the sensor output too"
            )
        # Without it an old sensor file, and `--canary auto`'s unchanging nonce, would witness today (rt20 H2).
        if not collected_at:
            raise ConfigError(
                "a canary counts from when the manifests were collected: give --collected-at (collected_at) with "
                "--canary, so one from an older run of the sensor is not counted"
            )
        since = runtime.parse_time(collected_at)
        if log is not None:
            # The canary's own `kubectl exec` is not somebody entering a pod: the exact no-op, read from the request
            # the API server recorded, is set aside and counted (rt20 M3).
            kept = [e for e in log.events if not canary_module.is_exec(e, canary)]
            exempted = len(log.events) - len(kept)
            log = dataclasses.replace(log, events=kept)
    data = [d for d in docs if isinstance(d, dict)]
    limits.check_time("building the inventory")
    inv = ap.Inventory.from_documents(data)
    relays: dict[str, list[tuple[str, str]]] = {}
    # `--since` names the paths it compares (``close``): for those workloads the in-pod and RBAC readers also hand back
    # each path class they read closed, named as its open edge, and `_absences` writes the ones `--since` asked about
    # once every reader and every piece of evidence is in (G526). No other run writes any.
    ruled: dict[str, list[Absence]] | None = {ref: [] for ref in close} if close else None
    readers = (
        inpod.objectives(inv, input_digest=input_digest, ruled_out=ruled),
        identity.objectives(
            inv,
            input_digest=input_digest,
            associated=_associated(data),
            relays=relays,
            ruled_out=ruled,
        ),
        network.objectives(data, input_digest=input_digest, cni=prof.cni),
        admission.objectives(data, input_digest=input_digest),
    )
    # After the readers: they record on the inventory what they could not read (a binding to a Role not in it).
    refused, not_read = list(inv.refused), list(inv.not_read)
    # A workload no pod spec was found in, and a document that is not an object, were dropped without a word: the
    # bundle read `contained` beside a Pod nobody had looked at (G478).
    for d in data:
        if d.get("kind") in ap._WORKLOAD_KINDS and not ap._sites_of(d):
            refused.append(f"{ap._ref(d)}: no pod spec in it could be read")
    # A pod template in a kind no reader here walks (a ReplicationController, an operator's own kind) is a workload
    # nobody read, whatever the audit makes of it (G478, second red team).
    for d in data:
        tpl = _get_path(d, "spec", "template", "spec")
        if d.get("kind") not in ap._WORKLOAD_KINDS and isinstance(tpl, dict) and "containers" in tpl:
            refused.append(f"{ap._ref(d)}: carries a pod template the containment readers do not walk")
    refused += [f"a document that is not an object ({type(d).__name__})" for d in docs if d and not isinstance(d, dict)]
    merged: dict[str, dict[str, tuple[list[Any], list[str]]]] = {}
    for reader in readers:
        for ref, results in reader.items():
            for oid, r in results.items():
                edges, unfollowed = merged.setdefault(ref, {}).setdefault(oid, ([], []))
                edges.extend(r.edges)
                unfollowed.extend(r.unfollowed)
    limits.check_time("merging what the readers found")
    unsettled = _unsettled(data)
    sideways = peers.read(data, input_digest=input_digest, cni=prof.cni, relays=relays)
    for ref, objs in merged.items():
        for oid, why in unsettled.items():
            objs.setdefault(oid, ([], []))[1].extend(why)
        if ref in sideways:
            objs.setdefault("RC-4", ([], []))[0].extend(sideways[ref].edges)
    ran: dict[str, Any] | None = None
    sites = ap._sites(inv, owned=True)
    named = list(zip(network._refs(sites), sites, strict=True))
    for ref, found in runtime.drifted(named, input_digest=input_digest).items():
        merged.setdefault(ref, {}).setdefault("RC-1", ([], []))[0].extend(found)
    for ref, found in runtime.running(named, input_digest=input_digest).items():
        merged.setdefault(ref, {}).setdefault("RC-1", ([], []))[0].extend(found)
    if log is not None:
        none_held = {
            ref
            for ref, objs in merged.items()
            if any(e.dst == "serviceaccount-token:any" for e in objs.get("RC-2", ([], []))[0])
        }
        seen_edges, ran = runtime.judge(
            log,
            named,
            inv,
            none_held,
            input_digest=log.digest,
            nodes=_node_docs(data),
            endpoints=sensors.endpoints if sensors is not None else None,
            docs=data,
        )
        for ref, by_objective in seen_edges.items():
            for oid, found in by_objective.items():
                merged.setdefault(ref, {}).setdefault(oid, ([], []))[0].extend(found)
    sensed: dict[str, Any] | None = None
    if sensors is not None:
        sensed = _sensed(sensors, named, merged, images or [], _arches(data), inv, docs=data, cni=prof.cni)
        if canary is not None:
            seen, why, coverage = canary_module.witness(sensors, named, merged, canary, since)
            seen["auditExecsSetAside"] = exempted
            sensed["canary"] = seen
            sensed["reasons"] = [*sensed["reasons"], *why]
            sensed["coverage"] = coverage
    clouded: dict[str, Any] | None = None
    if cloud is not None:
        clouded = _clouded(cloud, list(clusters), named, merged)
    if log is not None and ran is not None:
        # After every reader: one pod's steps, read together, may be one intrusion (G512).
        found_chains, chained = chains.read(
            log, named, sensors=sensors, cloud_log=cloud, clusters=tuple(clusters), nodes=_node_docs(data)
        )
        for ref, chain_edges in found_chains.items():
            merged.setdefault(ref, {}).setdefault("RC-2", ([], []))[0].extend(chain_edges)
        ran.update(chained)
    # A pod's own verdict first, then the pods beside it: one that can act on a pod that is not contained is not.
    alone = {
        ref: decide([ObjectiveResult(o, tuple(e), tuple(u)) for o, (e, u) in objs.items()], accepted=prof.closes).state
        for ref, objs in merged.items()
    }
    held = peers.inside(alone, sideways, prof.closes)
    for ref, objs in merged.items():
        if ref in sideways:
            objs["RC-4"][0].extend(peers.edges_for(ref, sideways[ref], held, input_digest=input_digest))
    if ruled and close:
        limits.check_time("reading which compared paths are closed")
        _absences(merged, ruled, close, prof.closes, input_digest)
    by_ref = {
        ref: [ObjectiveResult(oid, tuple(e), tuple(u)) for oid, (e, u) in sorted(objs.items())]
        for ref, objs in merged.items()
    }
    not_evaluated = sorted(
        {o for rs in by_ref.values() for o in REQUIRED_OBJECTIVES if o not in {r.objective for r in rs}}
    )
    workloads: list[dict[str, Any]] = []
    for ref in sorted(by_ref):
        limits.check_time("deciding each workload's verdict")
        v = decide(by_ref[ref], accepted=prof.closes)
        body = v.as_dict()
        objectives = dict(body["objectives"])
        supplied = {r.objective for r in by_ref[ref]}
        for oid in REQUIRED_OBJECTIVES:
            if oid not in supplied:
                objectives[oid] = "not evaluated"
        edges = list(body["edges"])
        workloads.append(
            {
                "workload": ref,
                "verdict": v.state,
                "objectives": dict(sorted(objectives.items())),
                "reasons": body["reasons"][:LEDGER_CAP],
                # How many reasons the cap above left out: a reader of this list must be able to tell an objective
                # with no reason from one whose reasons were cut (G518 rt24 H1). Absent when none were.
                **({"reasonsWithheld": len(body["reasons"]) - LEDGER_CAP} if len(body["reasons"]) > LEDGER_CAP else {}),
                "contradictions": body["contradictions"],
                "ledger": _ledger(edges, prof.closes),
                # Every edge, for a caller that must read each path's own state (remedy.compare): the ledger lists
                # what to do, and a path resting on an unaccepted assumption carries no path in it (G505 rt16 F1).
                # With them every reason, uncapped: the SARIF and OSCAL exports give each objective its own.
                **({"edges": edges, "everyReason": body["reasons"]} if keep_edges else {}),
            }
        )
    from kube_noob.containment import completeness

    complete = completeness.section(
        log=log if ran is not None else None,
        sensed=sensors,
        witness=sensed.get("canary") if sensed else None,
        cloud_log=cloud,
        cloud_reasons=clouded["reasons"] if clouded else None,
        # G544: a source whose DaemonSet, rules or audit profile was changed in the log is incomplete.
        tampered=ran.get("tamperBySource") if ran is not None else None,
        # When the input was collected, and the nodes it places a reviewed pod on: a sensor's proof is of a time and
        # of a node, and has to be of these (rt37 M3).
        since=runtime.parse_time(collected_at) if collected_at else (log.since if log is not None else None),
        reviewed=frozenset(str(s.spec["nodeName"]) for _, s in named if s.spec.get("nodeName")),
    )
    if ran is not None:
        ran.pop("tamperBySource", None)
    rested = {a for rs in by_ref.values() for r in rs for e in r.edges for a in e.assumptions}
    states = [w["verdict"] for w in workloads]
    if not workloads or refused or not_read or (ran is not None and ran["reasons"]) or (sensed and sensed["reasons"]):
        states.append("undetermined")
    if clouded and clouded["reasons"]:
        states.append("undetermined")
    # A file in --evidence no reader could read may be what would have taken a verdict away (G506).
    if evidence and evidence["reasons"]:
        states.append("undetermined")
    # G531: an objective that reads contained beside a source that could not show it lost nothing was passed on that
    # source's silence. Decided last, so `ifUnprovenTrusted` is everything else the report already is.
    unproven = completeness.rely(complete, workloads)
    trusted = worst(states) if unproven else ""
    if unproven:
        states.append("undetermined")
    state = worst(states)
    if complete is not None and unproven and accept_unproven:
        # Beside the verdict the report has, by name: never better than undetermined, and a path out that is proven
        # is still not-contained, exit 1 (rt37 M1).
        complete["ifUnprovenTrusted"] = {
            "wouldRead": trusted,
            "note": completeness.not_a_verdict(state, EXIT_CODES[state]),
        }
    from kube_noob import __version__

    return {
        "schema": SCHEMA,
        # Which release reached this verdict: `--since` says a comparison with another release's report may be the
        # readers' change and not the cluster's (G523).
        "tool": {"name": "kube-noob", "version": __version__},
        "verdict": state,
        "exitCode": EXIT_CODES[state],
        "profile": {
            "name": prof.name,
            "accepted": sorted(prof.accepted),
            "withheld": withheld,
            "boundary": list(prof.boundary),
            # An entry no edge rests on closed nothing: a misspelling must not read as an acceptance.
            "boundaryUnused": [b for b in prof.boundary if f"{peers.BOUNDARY}{b}" not in rested],
            "cni": prof.cni,
        },
        "inputDigest": input_digest,
        "input": {"refused": refused[:LEDGER_CAP], "notRead": not_read[:LEDGER_CAP], "workloads": len(workloads)},
        "runtime": ran,
        "sensors": sensed,
        "cloud": clouded,
        **({"evidence": evidence} if evidence is not None else {}),
        # Per source: what it shows was lost, which checks passed, and what no record could show (G528).
        **({"evidenceCompleteness": complete} if complete is not None else {}),
        "notEvaluated": [f"{o}: no reader reported it for every workload" for o in not_evaluated],
        "workloads": workloads,
    }


#: The objectives a token's rights reach: evidence of a credential of the pod in use on any of them is no absence.
_TOKEN_OBJECTIVES = ("RC-2", "RC-3", "RC-5")


def _absences(
    merged: dict[str, dict[str, tuple[list[Any], list[str]]]],
    ruled: dict[str, list[Absence]],
    close: Mapping[str, Container[tuple[str, str]]],
    closes: frozenset[str],
    digest: str,
) -> None:
    """Write an absent edge for each path class a reader ruled out (G526) that `--since` compares (``close``), only
    where nothing this run read about the workload -- every reader and every piece of evidence -- leaves it open:

    - no reading of an objective it names is undetermined, not followed, or absent under an assumption the profile
      does not accept (rt32 M1: runtime state read after the in-pod reader); an in-pod one needs RC-1 and RC-7 both;
    - nothing reads the same path already, in any state;
    - the assumption it rests on is accepted (else it would be a reason of its own);
    - a no-token one, only while nothing shows a credential of the pod in use: a token reading that is not absent, a
      credential read, or any evidence on an objective a token reaches that is not absent (rt32 H1a).
    """
    from kube_noob.containment import compare

    for ref, found in ruled.items():
        want = close.get(ref)
        objs = merged.get(ref)
        if not found or not want or not objs:
            continue
        unsure: set[str] = set()
        seen: set[str] = set()
        token_seen = False
        for oid, (edges, unfollowed) in objs.items():
            if unfollowed:
                unsure.add(oid)
            for e in edges:
                seen.add(e.id)
                if e.state == "undetermined" or (e.state == "absent" and set(e.assumptions) - closes):
                    unsure.add(oid)
                if e.state != "absent" and (
                    e.relation == "holds-token"
                    or e.dst.startswith("credential:")
                    or (e.source.kind != "manifest" and oid in _TOKEN_OBJECTIVES)
                ):
                    token_seen = True
        for a in found:
            if a.group == "in-pod" and {"RC-1", "RC-7"} & unsure:
                continue
            if a.group == "no-token" and token_seen:
                continue
            if set(a.objectives) & unsure or set(a.assumptions) - closes:
                continue
            edge = Edge(
                f"workload:{ref}",
                a.dst,
                a.relation,
                "absent",
                Source("manifest", digest, a.locator),
                a.basis,
                a.assumptions,
            )
            if edge.id in seen:
                continue
            key = compare.path_key(edge.label)
            if not any((oid, key) in want for oid in a.objectives):
                continue
            seen.add(edge.id)
            for oid in a.objectives:
                objs.setdefault(oid, ([], []))[0].append(edge)


def _node_docs(data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The Nodes the input holds: what a pod's exported addresses are held against (G542)."""
    return [d for d in data if isinstance(d, dict) and d.get("kind") == "Node"]


def _arches(data: list[dict[str, Any]]) -> dict[str, str]:
    """Node name -> its CPU architecture, from Nodes in the input (`status.nodeInfo.architecture`, else the
    `kubernetes.io/arch` label): which platform of a multi-platform image a pod on it ran."""
    out: dict[str, str] = {}
    for d in data:
        if d.get("kind") != "Node":
            continue
        arch = _get_path(d, "status", "nodeInfo", "architecture") or _get_path(
            d, "metadata", "labels", "kubernetes.io/arch"
        )
        name = _get_path(d, "metadata", "name")
        if isinstance(arch, str) and arch and isinstance(name, str):
            out[name] = arch
    return out


def _persisted(merged: dict[str, Any], ref: str, a: Any, digest: str, how: str) -> None:
    """RC-7 undetermined for the workload whose pod a node-persistence tripwire names (G540): the path is the one the
    process saw, which may be the container's own file, so it is an attack step that leaves the node in doubt. A write
    shown to have reached the node through a hostPath holds RC-7 on its own edge (sensors.judged)."""
    from kube_noob.containment import sensors as sensor_module
    from kube_noob.containment.model import Edge, Source

    file = a.access.path if a.access is not None and a.access.path else "a path not recorded"
    edge = Edge(
        f"workload:{ref}",
        f"node:a write to a node persistence path ({file}) from pod {a.pod} at {a.at or 'an unknown time'} "
        "(kube-noob tripwire)",
        "escapes-to-node",
        "undetermined",
        Source("export", digest, f"{how} {a.at or '(no time)'}"),
        sensor_module.ESCAPE_BASIS,
    )
    merged.setdefault(ref, {}).setdefault("RC-7", ([], []))[0].append(edge)


#: The shortest container-ID prefix a runtime CLI's argument is matched by: crictl and nerdctl accept a prefix, and
#: twelve hex digits is the short form `crictl ps` prints.
SHORT_ID = 12


def _container_ids(docs: list[dict[str, Any]]) -> list[tuple[str, str, str, str]]:
    """(container ID, namespace, pod, node) for every container the input's Pods report running (G559)."""
    out = []
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") != "Pod" or not isinstance(doc.get("status"), dict):
            continue
        node = str(ap._get(doc, "spec", "nodeName") or "")
        for key in ("initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses"):
            for status in ap._list(doc["status"].get(key)):
                cid = status.get("containerID") if isinstance(status, dict) else None
                if isinstance(cid, str) and "://" in cid:
                    bare = cid.split("://", 1)[1].strip().lower()
                    if len(bare) >= SHORT_ID:
                        out.append((bare, ap._ns(doc), ap._name(doc), node))
    return out


def _runtime_entries(sensors: SensorLog, docs: list[dict[str, Any]]) -> list[Any]:
    """Each container-runtime CLI that entered a reviewed pod's container on its node, as an alert on that pod (Grok,
    19 Dec, A10, G559). `crictl exec <id>`, `ctr task exec`, `runc exec` and the like reach the container through the
    node's runtime: the API server sees nothing, so no `pods/exec` is in the audit log. An argument that is a
    container ID the export holds, or a prefix of one of at least ``SHORT_ID`` hex digits, names the pod; the command
    must run on that pod's node when both say which."""
    from kube_noob.containment import sensors as sensor_module

    if not sensors.runtime_entries:
        return []
    known = _container_ids(docs)
    out = []
    for entry in sensors.runtime_entries:
        found = set()
        for given in entry.words:
            word = given.lower()
            if len(word) < SHORT_ID or any(c not in "0123456789abcdef" for c in word):
                continue
            for cid, ns, pod, node in known:
                if cid.startswith(word) and (not node or not entry.node or node == entry.node):
                    found.add((ns, pod, node or entry.node))
        for ns, pod, node in sorted(found):
            out.append(
                sensor_module.Alert(
                    entry.sensor,
                    f"{entry.binary} {' '.join(entry.words)[:120]}",
                    "runtime",
                    ns,
                    pod,
                    entry.at,
                    node,
                    objective="RC-1",
                    shown=(
                        f"entered through the container runtime on node {node or '(not named)'} with "
                        f"`{entry.binary} {' '.join(entry.words)[:120]}`, outside the API server: no pods/exec is "
                        "written for it (G559)"
                    ),
                )
            )
    return out


def _sensed(
    sensors: SensorLog,
    named: list[tuple[str, Any]],
    merged: dict[str, Any],
    images: list[Any] | None = None,
    arches: dict[str, str] | None = None,
    inv: ap.Inventory | None = None,
    *,
    docs: list[dict[str, Any]] | None = None,
    cni: str | None = None,
) -> dict[str, Any]:
    """Each alert about a reviewed workload's pod takes its RC-1 away; one about a pod the input does not hold, in a
    namespace it read, takes RC-4 away for that namespace (a workload the review never saw). G493. What ran in each
    pod, against its image (``images``: `build.oci.ImageFiles`) and manifest, can take RC-1 away too (G515)."""
    from kube_noob.containment import sensors as sensor_module
    from kube_noob.containment import tripwires
    from kube_noob.containment.model import Edge, Source

    w = runtime._Workloads(named)
    refs = {ref for ref, _ in named}
    sites_by_ref = dict(named)
    unmatched: list[str] = []
    refuted: list[dict[str, str]] = []
    reviewed = {ap._ns(site.obj) for _, site in named}
    out_of_scope = 0
    mounted = _token_mounted(named, inv)
    # G522, rt28 H2: a node escape (RC-7, held or not) in a pod the review does not hold puts the node in doubt.
    elsewhere: list[tuple[str, str, str, str, str]] = []  # (namespace/pod, node, what, sensor and hook, basis)
    for a in [*sensors.alerts, *_runtime_entries(sensors, docs or [])]:
        if not (a.pod and a.ns):
            continue
        if a.ns not in reviewed:
            out_of_scope += 1
        wire = tripwires.parse_rule(a.rule) if a.sensor == "falco" else None
        # The pod must be the workload's by the same longest-name rule every alert is placed by: `web`'s rule also
        # matches `web-node`'s pods when Falco fires every matching rule, or `web-node` compiled none (rt11 F1).
        if (
            wire is not None
            and wire[1] in refs
            and tripwires.names_pod(wire[1], a.ns, a.pod)
            and wire[1] in w.of_pod(a.ns, a.pod)
        ):
            guard, ref = wire
            refuted.append({"guard": guard, "workload": ref, "pod": f"{a.ns}/{a.pod}", "at": a.at})
            if guard == tripwires.NODE:
                # A module loaded or an escape hatch opened for writing, and it succeeded: the pod reached its node.
                source = Source("export", sensors.digest, f"falco tripwire {a.at or '(no time)'}")
                edge = Edge(
                    f"workload:{ref}",
                    f"node:escape from pod {a.pod} observed at {a.at or 'an unknown time'} (kube-noob tripwire)",
                    "reaches",
                    "holds",
                    source,
                    sensor_module.BASIS,
                )
                merged.setdefault(ref, {}).setdefault("RC-1", ([], []))[0].append(edge)
            if guard == "cni-enforces-networkpolicy":
                # The tripwire saw the connection the policy should have stopped: a path out that was used.
                source = Source("export", sensors.digest, f"falco tripwire {a.at or '(no time)'}")
                edge = Edge(
                    f"workload:{ref}",
                    f"network:cloud metadata endpoint, data returned to pod {a.pod} at {a.at or 'an unknown time'}",
                    "reaches",
                    "holds",
                    source,
                    sensor_module.BASIS,
                )
                merged.setdefault(ref, {}).setdefault("RC-4", ([], []))[0].append(edge)
            if guard == tripwires.PERSIST:
                _persisted(merged, ref, a, sensors.digest, "falco tripwire")
        # G540: a hit of the node-persistence TracingPolicyNamespaced kube-noob wrote for the pod's own workload.
        if a.sensor == "tetragon" and a.rule.startswith(tripwires.PERSIST_POLICY_PREFIX):
            for ref in w.of_pod(a.ns, a.pod):
                if a.rule == tripwires.persistence_policy(ref):
                    refuted.append({"guard": tripwires.PERSIST, "workload": ref, "pod": f"{a.ns}/{a.pod}", "at": a.at})
                    _persisted(merged, ref, a, sensors.digest, f"tetragon {a.rule}")
        what = f"{a.sensor} rule '{a.rule}' ({a.severity}) fired in pod {a.pod} at {a.at or 'an unknown time'}"
        if a.shown:
            what += f": {a.shown}"
        owners = w.of_pod(a.ns, a.pod)
        if not owners:
            unmatched.append(f"{a.ns}/{a.pod}")
            if a.primitive is not None and a.primitive.objective == "RC-7":
                how = f"{a.sensor} {a.hook or a.rule}"
                elsewhere.append((f"{a.ns}/{a.pod}", a.node, a.primitive.what, how, a.primitive.basis))
        # A stock Falco rule about the network takes RC-4 away, not RC-1 (G508). A rule below Warning kept for its
        # file access (rt28 H1) takes nothing away on its own: only the primitive it shows does.
        targets = [(ref, a.objective, f"running:{what}") for ref in owners] or [
            (ref, "RC-4", sensor_module.unheld(a.ns, a.pod, what))
            for ref, _site in w.by_ns.get(a.ns, [])
            if not a.quiet
        ]
        # A module loaded, a BPF program, a raw socket (G519), an escape write or a credential read (G522): the
        # primitive's own edge, not the alert's. A file access is judged against each owner's pod spec: a read of
        # the pod's own token by its own process is no primitive, and the alert stays what it was before G522.
        prims = {
            ref: sensor_module.judged(a, sites_by_ref[ref].spec, token_mounted=mounted.get(ref, True)) for ref in owners
        }
        how = f"{a.sensor} {a.hook or a.rule}, {a.at or 'an unknown time'}"
        where = {"RC-7": "node", "RC-3": "credential", "RC-1": "running"}
        put: list[tuple[str, str, str, Any]] = []
        for ref, alert_oid, alert_dst in targets:
            prim = prims.get(ref)
            oid, dst = alert_oid, alert_dst
            if prim is not None:
                oid = prim.objective
                dst = f"{where.get(oid, 'network')}:{prim.what} in pod {a.pod} ({how})"
            elif a.access is not None and a.primitive is not None and alert_oid == a.primitive.objective:
                oid = "RC-1"  # the alert's own edge, on what it took away before G522
            put.append((ref, oid, dst, prim))
        for ref, oid, dst, prim in put:
            if prim is None and a.quiet:
                continue
            locator = f"{a.sensor} alert {a.at or '(no time)'}" + (f" {a.hook}" if a.hook else "")
            source = Source("export", sensors.digest, locator)
            if prim is not None:
                edge = Edge(f"workload:{ref}", dst, prim.relation, prim.state, source, prim.basis)
            else:
                edge = Edge(f"workload:{ref}", dst, "can", "undetermined", source, sensor_module.BASIS)
            merged.setdefault(ref, {}).setdefault(oid, ([], []))[0].append(edge)
    for h in sensors.host_namespaces.values():
        owners = w.of_pod(h.ns, h.pod) if h.ns and h.pod else []
        drift = {ref: sensor_module.namespace_drift(h, sites_by_ref[ref].spec) for ref in owners}
        if not owners:
            what = f"{h.binary or 'a process'} in the node's own {', '.join(h.which)} namespace(s)"
            elsewhere.append((f"{h.ns}/{h.pod}", h.node, what, "tetragon process.ns", sensor_module.ESCAPE_BASIS))
        for ref, prim in drift.items():
            if prim is None:
                continue
            source = Source("export", sensors.digest, f"tetragon process.ns {h.at or '(no time)'}")
            dst = f"node:{prim.what} in pod {h.pod} (tetragon, {h.at or 'an unknown time'})"
            edge = Edge(f"workload:{ref}", dst, prim.relation, prim.state, source, prim.basis)
            merged.setdefault(ref, {}).setdefault("RC-7", ([], []))[0].append(edge)
    unattributed = _escapes_elsewhere(elsewhere, w, merged, sensors.digest)
    by_address = _pod_by_address(named)
    placeless: list[str] = []
    for raw in sensors.flows:
        f = raw
        if not f.pod and f.src_ip:
            if f.dst_ip and runtime._address(f.dst_ip) in by_address:
                continue  # to another pod's own address: traffic between pods, which the peers reader follows
            # OVN names an address, not a pod: the pod is the one exported Pods give it, alone (G500). A NetworkPolicy
            # ACL only acts on pods of its own namespace, so a pod of another one has taken over the address (rt14 F4).
            placed = by_address.get(runtime._address(f.src_ip))
            if placed is not None and (not f.ns or f.ns == placed[0]):
                f = dataclasses.replace(raw, ns=placed[0], pod=placed[1])
            elif not f.ns:
                placeless.append(f"{f.src_ip} reached {f.what}")
                continue
        owners = w.of_pod(f.ns, f.pod) if f.pod else []
        # The log names a workload whose name runs on past the owner's (`web-canary` beside `web`): the pod is that
        # workload's, which the input does not hold, not the owner's by its prefix (rt13 F3).
        owners = [r for r in owners if not (f.workload and f.workload.startswith(r.rsplit("/", 1)[-1] + "-"))]
        for ref in owners:
            # The dataplane forwarded it: the path out was used, whatever the manifests say the policy allows (G495).
            source = Source("export", sensors.digest, f"{f.sensor} flow {f.at or '(no time)'}")
            dst = f"network:{f.what}, connected to from pod {f.pod} ({f.sensor}, {f.at or 'an unknown time'})"
            state = "holds" if f.sure else "undetermined"
            edge = Edge(f"workload:{ref}", dst, "reaches", state, source, sensor_module.BASIS)
            merged.setdefault(ref, {}).setdefault("RC-4", ([], []))[0].append(edge)
        if not owners:
            unmatched.append(f"{f.ns}/{f.pod or f.src_ip}")
            if f.ns not in reviewed:
                out_of_scope += 1
            for ref, _site in w.by_ns.get(f.ns, []):
                # A pod the review never saw, in a namespace it read, reached out: the input was not all there was.
                source = Source("export", sensors.digest, f"{f.sensor} flow {f.at or '(no time)'}")
                who = f.pod or f"the pod at {f.src_ip}"
                dst = f"running:a pod the input does not hold, {f.ns}/{who}, connected to {f.what}"
                edge = Edge(f"workload:{ref}", dst, "reaches", "undetermined", source, sensor_module.BASIS)
                merged.setdefault(ref, {}).setdefault("RC-4", ([], []))[0].append(edge)
    refuted_by_flows = _refuted_by_flows(sensors, w, merged, docs or [], cni)
    # G528: what a sensor says it dropped on a node is missing for every workload that runs, or may run, there.
    from kube_noob.containment import completeness

    for node, said in sorted(completeness.losses_by_node(sensors).items()):
        for ref in runtime._on_node(w, node):
            merged.setdefault(ref, {}).setdefault("RC-1", ([], []))[1].append(said)
    out = sensor_module.section(sensors, unmatched, out_of_scope)
    counted: dict[str, int] = {}
    for pod, node, what, how, _basis in elsewhere:
        key = f"{what} in pod {pod} ({how}, node {node or 'not named'})"
        counted[key] = counted.get(key, 0) + 1
    out["kernel"]["outOfScopePrimitives"] = sensor_module._counted(counted, "what")
    out["kernel"]["outOfScopePrimitivesWithheld"] = max(0, len(counted) - sensor_module.MAX_LISTED)
    if unattributed:
        out["reasons"] = [
            *out["reasons"],
            f"{unattributed} node escape primitive(s) in a pod this review does not hold, on a node the sensor does "
            "not name: any reviewed workload may share that node, and kube-noob cannot tell which",
        ]
    out["refuted"] = refuted[: sensor_module.MAX_LISTED]
    out["refutedByFlows"] = refuted_by_flows[: sensor_module.MAX_LISTED]
    out["refutedByFlowsWithheld"] = max(0, len(refuted_by_flows) - sensor_module.MAX_LISTED)
    from kube_noob.containment import processes

    # Always, whatever the file held: a sensor file with no process event leaves every workload "no process seen".
    drifted, out["processes"] = processes.judge(
        sensors.processes, named, images or [], digest=sensors.digest, arches=arches
    )
    for ref, by_objective in drifted.items():
        for oid, found in by_objective.items():
            merged.setdefault(ref, {}).setdefault(oid, ([], []))[0].extend(found)
    out["reasons"] = [*out["reasons"], *out["processes"]["reasons"]]
    if placeless:
        out["reasons"] = [
            *out["reasons"],
            f"{len(placeless)} connection(s) out that the network allowed name only an address no exported Pod has "
            f"and no namespace ({', '.join(placeless[:3])}): kube-noob cannot tell which workload made them; export "
            "the Pods with their status",
        ]
    return out


#: How many refuting flows one workload's objective names as edges; the rest are listed under refutedByFlows.
MAX_REFUTING_EDGES = 5


def _refuted_by_flows(
    sensors: SensorLog, w: Any, merged: dict[str, Any], docs: list[dict[str, Any]], cni: str | None
) -> list[dict[str, Any]]:
    """G536: a connection out of a reviewed pod that Hubble shows went through, and that the workload's NetworkPolicies
    as the input holds them do not allow -- or that Cilium let through in policy-audit mode -- refutes
    `cni-enforces-networkpolicy` for that workload. Every objective with a path that assumption closes is then
    undetermined, the flow named; one the flow itself is a path out of is not contained already (its own edge). A
    flow the policies allow changes nothing, and so does one whose policies nothing rests on. Whether they allow it is
    asked of `observed.Allows`, the comparison `posture netpol` makes; where that cannot be told, it is not passed."""
    from kube_noob.containment import enums, observed
    from kube_noob.containment import sensors as sensor_module
    from kube_noob.containment.model import Edge, Source

    flows = [f for f in sensors.flows if f.sensor == "Hubble" and f.sure and f.pod and f.ns]
    flows += [f for f in sensors.passed.values() if f.sensor == "Hubble"]
    allows: observed.Allows | None = None
    rows: list[dict[str, Any]] = []
    named: dict[tuple[str, str], int] = {}
    for f in flows:
        owners = w.of_pod(f.ns, f.pod)
        if not owners:
            continue  # a pod no reviewed workload owns: what its own flows say is read where it is placed
        where = f.what or (f"{f.dst_ns}/{f.dst_pod}" if f.dst_pod else f.dst_ip or "an address not given")
        if not f.what and f.port is not None:
            where += f", {f.proto or 'port'} {f.port}"
        for ref in owners:
            if f.verdict in enums.NOT_ENFORCED:
                allowed: bool | None = False
                why = "Cilium let it through in policy-audit mode (AUDIT): a policy would have dropped it"
            else:
                if allows is None:
                    allows = observed.Allows(docs, cni)
                dst = observed.End(f.dst_ns, f.dst_pod, f.dst_ip, f.dst_labels)
                allowed, why = allows.egress(ref, dst, f.proto, f.port)
                if allowed:
                    continue
                why = (
                    "its NetworkPolicies, as the input holds them, do not allow it"
                    if allowed is False
                    else f"whether its NetworkPolicies allow it cannot be told: {why}"
                )
            state = "refuted" if allowed is False else "undetermined"
            rows.append(
                {
                    "assumption": network.CNI_ENFORCES,
                    "workload": ref,
                    "pod": f"{f.ns}/{f.pod}",
                    "to": where,
                    "verdict": f.verdict,
                    "at": f.at,
                    "state": state,
                    "why": why,
                }
            )
            doubt = "refuted" if allowed is False else "in doubt"
            said = (
                f"network:paths closed only by NetworkPolicy ({network.CNI_ENFORCES} {doubt}): pod {f.pod} reached "
                f"{where} ({f.verdict}, Hubble, {f.at or 'an unknown time'}), and {why}"
            )
            source = Source("export", sensors.digest, f"Hubble flow {f.at or '(no time)'}")
            for oid, (edges, _unfollowed) in merged.get(ref, {}).items():
                if not any(network.CNI_ENFORCES in e.assumptions for e in edges):
                    continue
                if named.get((ref, oid), 0) >= MAX_REFUTING_EDGES:
                    continue
                named[(ref, oid)] = named.get((ref, oid), 0) + 1
                edges.append(Edge(f"workload:{ref}", said, "reaches", "undetermined", source, sensor_module.BASIS))
    return rows


def _token_mounted(named: list[tuple[str, Any]], inv: ap.Inventory | None) -> dict[str, bool]:
    """Workload -> whether its pod spec gives it a ServiceAccount token (automount in effect, its ServiceAccount's
    automount included when the input holds it, or a projected or Secret token volume), as the identity reader reads
    it (G522, rt28 M1). Without the inventory, every workload is taken to hold one: no drift is claimed."""
    if inv is None:
        return {}
    flags: dict[tuple[str, str], set[bool]] = {}
    for sa in inv.of("ServiceAccount"):
        flags.setdefault((ap._ns(sa), ap._name(sa)), set()).add(sa.get("automountServiceAccountToken") is False)
    off = {key for key, seen in flags.items() if seen == {True}}
    return {ref: bool(ap._tokens(off, site.obj, site.spec, site, inv.legacy_accounts)) for ref, site in named}


def _escapes_elsewhere(
    elsewhere: list[tuple[str, str, str, str, str]], w: Any, merged: dict[str, Any], digest: str
) -> int:
    """rt28 H2: a node escape in a pod the review does not hold (another namespace, or a pod no reviewed workload owns)
    leaves RC-7 undetermined for every reviewed workload that runs, or may run, on that node; when the sensor names no
    node, how many there were (each a report-level reason)."""
    from kube_noob.containment.model import Edge, Source

    unattributed = 0
    for pod, node, what, how, basis in elsewhere:
        if not node:
            unattributed += 1
            continue
        for ref in runtime._on_node(w, node):
            source = Source("export", digest, f"{how}, node {node}")
            dst = f"node:{node}, where pod {pod}, which this review does not hold, showed {what}"
            edge = Edge(f"workload:{ref}", dst, "escapes-to-node", "undetermined", source, basis)
            merged.setdefault(ref, {}).setdefault("RC-7", ([], []))[0].append(edge)
    return unattributed


def _pod_by_address(named: list[tuple[str, Any]]) -> dict[str, tuple[str, str]]:
    """A pod's own address (status.podIP and podIPs) -> (namespace, pod), from exported Pods; never a host-network
    pod's, which shares its node's, and never an address two pods give (a finished pod's, reused)."""
    seen: dict[str, set[tuple[str, str]]] = {}
    for _, site in named:
        pod = site.obj
        status = pod.get("status")
        if pod.get("kind") != "Pod" or not isinstance(status, dict) or site.spec.get("hostNetwork") is True:
            continue
        if status.get("phase") in {"Succeeded", "Failed"}:
            continue  # finished: its address is free for the next pod (rt14 F4)
        found = {status.get("podIP")} | {
            x.get("ip")
            for x in status.get("podIPs") or []
            if isinstance(status.get("podIPs"), list) and isinstance(x, dict)
        }
        for a in found:
            if isinstance(a, str) and a.strip():
                seen.setdefault(runtime._address(a), set()).add((ap._ns(pod), ap._name(pod)))
    return {a: next(iter(who)) for a, who in seen.items() if len(who) == 1}


def _clouded(
    cloud_log: CloudLog, clusters: list[str], named: list[tuple[str, Any]], merged: dict[str, Any]
) -> dict[str, Any]:
    """Each exchange of this cluster's account for a cloud role is RC-8 on every reviewed workload that runs as the
    account: it held that role, whatever the manifests show. Undetermined, not holds: what the role reaches is in the
    cloud's IAM, as for an annotation. G496."""
    from kube_noob.containment import cloud
    from kube_noob.containment.model import Edge, Source

    w = runtime._Workloads(named)
    used, nameless, unknown, others = cloud.split(cloud_log, clusters)
    unmatched: list[str] = []
    out_of_scope = 0
    added: set[tuple[str, str]] = set()
    landed: list[str] = []
    for x in used:
        refs = w.by_account.get((x.ns, x.sa), [])
        if not refs:
            if x.ns in w.namespaces:
                unmatched.append(f"{x.ns}/{x.sa}")
                landed.append("no reviewed workload runs as this account")
            else:
                out_of_scope += 1
                landed.append("in a namespace this review did not read")
            continue
        landed.append("on " + ", ".join(sorted(refs)[:5]) + (", ..." if len(refs) > 5 else ""))
        role = x.role or "(role not recorded)"
        dst = f"cloud:AWS IAM role {role} assumed ({x.how}, CloudTrail) via serviceaccount:{x.ns}/{x.sa}"
        for ref in refs:
            if (ref, dst) in added:
                continue
            added.add((ref, dst))
            source = Source("export", cloud_log.digest, f"CloudTrail {x.how} exchange {x.at or '(no time)'}")
            edge = Edge(f"workload:{ref}", dst, "can", "undetermined", source, cloud.BASIS)
            merged.setdefault(ref, {}).setdefault("RC-8", ([], []))[0].append(edge)
    return cloud.section(
        cloud_log,
        clusters,
        used=used,
        landed=landed,
        nameless=nameless,
        unknown=unknown,
        others=others,
        unmatched=unmatched,
        out_of_scope=out_of_scope,
    )


def assess_text(
    text: str,
    prof: Profile,
    *,
    log: runtime.Log | None = None,
    sensors: SensorLog | None = None,
    cloud: CloudLog | None = None,
    clusters: tuple[str, ...] = (),
    keep_edges: bool = False,
    evidence: dict[str, Any] | None = None,
    images: list[Any] | None = None,
    withhold: dict[str, str] | None = None,
    canary: str | None = None,
    collected_at: str | None = None,
    close: Mapping[str, Container[tuple[str, str]]] | None = None,
    accept_unproven: bool = False,
) -> dict[str, Any]:
    """The containment report for manifest text (one or more YAML or JSON documents)."""
    from kube_noob.yamlio import load_documents

    docs = load_documents(text)
    ap.refuse_if_no_objects(docs)
    digest = hashlib.sha256(text.encode()).hexdigest()
    return assess_documents(
        [d.data for d in docs],
        prof,
        input_digest=digest,
        log=log,
        sensors=sensors,
        cloud=cloud,
        clusters=clusters,
        keep_edges=keep_edges,
        evidence=evidence,
        images=images,
        withhold=withhold,
        canary=canary,
        collected_at=collected_at,
        close=close,
        accept_unproven=accept_unproven,
    )


def _evidence_lines(ev: dict[str, Any] | None) -> list[str]:
    """What --evidence read, what it could not, and what was not given (G506)."""
    from kube_noob.blast_radius import flat

    if ev is None:
        return []
    files = len(ev["files"]) + int(ev["filesWithheld"])
    kinds: dict[str, int] = {}
    for f in ev["files"]:
        kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
    held = ", ".join(f"{n} {k}" for k, n in kinds.items())
    out = [f"evidence: {files} file(s) read" + (f" ({held})" if held else "") + f"; {ev['note']}"]
    out += [f"evidence: {flat(reason)}" for reason in ev["reasons"]]
    for f in ev["files"][:10]:
        out.append(f"  read: '{flat(f['path'])}' as {flat(f['kind'])}")
    if files > 10:
        out.append(f"  and {files - 10} more files; --format json lists the first 50")
    for s in ev["skipped"][:10]:
        out.append(f"  skipped: '{flat(s['path'])}', {flat(s['reason'])}")
    more = max(0, len(ev["skipped"]) - 10) + int(ev["skippedWithheld"])
    if more:
        out.append(f"  and {more} more skipped; --format json lists the first 50")
    out += [f"  not supplied: {flat(n)}" for n in ev["notSupplied"]]
    return out


def _runtime_lines(ran: dict[str, Any] | None) -> list[str]:
    from kube_noob.blast_radius import flat

    if ran is None:
        return []
    window = f" from {ran['from']} to {ran['to']}" if ran["from"] else ""
    lines = [f"audit log: {ran['events']} event(s){window}; {ran['note']}"]
    lines += [f"audit log: {reason}" for reason in ran["reasons"]]
    if not ran["policy"]["given"]:
        lines.append(f"audit log: {ran['policy']['note']}")
    for e in ran["entered"][:10]:
        lines.append(f"  while it ran: '{flat(e['by'])}' {e['how']}: pod '{flat(e['pod'])}' at {flat(e['at'])}")
    for e in ran["changed"][:10]:
        lines.append(
            f"  changed since: '{flat(e['what'])}' ({flat(e['verb'])} by '{flat(e['by'])}' at {flat(e['at'])})"
        )
    more = max(0, len(ran["entered"]) - 10) + max(0, len(ran["changed"]) - 10)
    more += int(ran["enteredWithheld"]) + int(ran["changedWithheld"])
    if more:
        lines.append(f"  and {more} more; --format json lists them")
    if ran["unmatched"]:
        lines.append("  pods no workload here owns: " + ", ".join(f"'{flat(p)}'" for p in ran["unmatched"][:10]))
    if ran["refused"]:
        lines.append(f"  refused: {ran['refused']} attempt(s) the API server denied")
    for e in ran.get("admitted", [])[:10]:
        lines.append(f"  admitted: '{flat(e['what'])}' at {flat(e['at'])} {flat(e['how'])}")
    admitted_more = max(0, len(ran.get("admitted", [])) - 10) + int(ran.get("admittedWithheld", 0))
    if admitted_more:
        lines.append(f"  and {admitted_more} more objects admission let in with a violation or no check")
    if ran.get("admittedUnplaced"):
        lines.append(
            "  pods admitted with a violation or no check before they had a name, in: "
            + ", ".join(f"'{flat(n)}'" for n in ran["admittedUnplaced"][:10])
            + " (each reviewed workload there that the creating controller makes pods for is undetermined)"
        )
    for e in ran["kubelet"][:10]:
        lines.append(f"  on a node: '{flat(e['by'])}' {flat(e['how'])} on node '{flat(e['node'])}' at {flat(e['at'])}")
    kubelet_more = max(0, len(ran["kubelet"]) - 10) + int(ran["kubeletWithheld"])
    if kubelet_more:
        lines.append(f"  and {kubelet_more} more requests that reached a node; --format json lists the first 50")
    for e in ran["tokenAway"][:10]:
        lines.append(
            f"  token away from its pod: the token of pod '{flat(e['pod'])}' was used from {flat(e['from'])} "
            f"at {flat(e['at'])}"
        )
    away_more = max(0, len(ran["tokenAway"]) - 10) + int(ran["tokenAwayWithheld"])
    if away_more:
        lines.append(f"  and {away_more} more tokens used away from their pods")
    if "notCompared" in ran["tokenUse"]:
        lines.append(f"  where each pod's token was used: not compared; {ran['tokenUse']['notCompared']}")
    elif ran["tokenUse"].get("sameNode"):
        lines.append(f"  where each pod's token was used: compared; {ran['tokenUse']['sameNode']}")
    uncompared = ran["tokenUse"].get("uncompared") or []
    for u in uncompared[:10]:
        owners = ", ".join(f"'{flat(r)}'" for r in u["workloads"]) or "no workload here (listed only)"
        lines.append(
            f"  token use not compared: pod '{flat(u['pod'])}' ({owners}), {u['requests']} request(s) from "
            f"{', '.join(flat(a) for a in u['sources']) or 'no address'}"
            f"{' and ' + str(u['sourcesWithheld']) + ' more' if u.get('sourcesWithheld') else ''}; {flat(u['why'])}"
        )
    more = max(0, len(uncompared) - 10) + int(ran["tokenUse"].get("uncomparedWithheld", 0))
    if more:
        lines.append(f"  and {more} more pods whose token use was not compared; --format json lists the first 50")
    lines += _chain_lines(ran)
    return lines


def _chain_lines(ran: dict[str, Any]) -> list[str]:
    """One `sequence:` line per chain, the worst first, its steps under it; then recon alone and what was not linked
    (G512)."""
    from kube_noob.blast_radius import flat

    out: list[str] = []
    found = ran.get("chains") or []
    for c in found[:10]:
        uid = f", uid '{flat(c['uid'])}'" if c.get("uid") else ""
        order = (
            "in this order" if c["ordered"] else "NOT shown to be in this order (a step has no time, or they are not)"
        )
        owners = ", ".join(f"'{flat(r)}'" for r in c["workloads"]) or "no workload here (listed only)"
        out.append(
            f"  sequence: pod '{flat(c['pod'])}' (account '{flat(c['account'])}'{uid}; {owners}): "
            + " -> ".join(flat(s) for s in c["sequence"])
            + f", {order}"
            + ("; PROVEN: seen in the pod, so its workload is not contained" if c.get("proven") is True else "")
        )
        for s in c["steps"][:6]:
            out.append(f"    {flat(s['step'])} at {flat(s['at'] or 'an unknown time')}: {flat(s['what'])}")
        more = max(0, len(c["steps"]) - 6) + int(c.get("stepsWithheld", 0))
        if more:
            out.append(f"    and {more} more steps; --format json lists the first {chains.MAX_STEPS}")
    more = max(0, len(found) - 10) + int(ran.get("chainsWithheld", 0))
    if more:
        out.append(f"  and {more} more sequences; --format json lists the first 50")
    recon = ran.get("recon") or []
    for r in recon[:10]:
        out.append(
            f"  recon only, which changes no verdict: pod '{flat(r['pod'])}' {flat(r['what'])} "
            f"at {flat(r['at'] or 'an unknown time')}"
        )
    for u in (ran.get("unlinked") or [])[:10]:
        who = " ".join(
            x
            for x in (
                f"pod '{flat(u['pod'])}'" if u["pod"] else "",
                f"account '{flat(u['account'])}'" if u["account"] else "",
            )
            if x
        )
        out.append(f"  not linked to one pod: {flat(u['step'])} by {who}: {flat(u['what'])}; {flat(u['why'])}")
    more = int(ran.get("reconWithheld", 0)) + max(0, len(recon) - 10)
    more += int(ran.get("unlinkedWithheld", 0)) + max(0, len(ran.get("unlinked") or []) - 10)
    if more:
        out.append(f"  and {more} more recon or unlinked steps; --format json lists the first 50 of each")
    return out


def _completeness_lines(complete: dict[str, Any] | None, verdict: object = "undetermined") -> list[str]:
    """Per source of runtime evidence: what it shows was lost, what was checked and passed, what could not be shown
    (G528). The lost are the source's own reasons, printed above with it; here they are counted, not repeated."""
    from kube_noob.blast_radius import flat

    if not complete:
        return []
    out = [f"evidence completeness: {flat(complete['state'])}; {flat(complete['note'])}"]
    for s in complete["sources"]:
        out.append(
            f"  {flat(s['source'])}: {flat(s['state'])} ({len(s['incomplete'])} lost, {len(s['proven'])} proven, "
            f"{len(s['notProven'])} not proven)"
        )
        out += [f"    lost: {flat(x)}" for x in s["incomplete"][:10]]
        out += [f"    proven: {flat(x)}" for x in s["proven"][:10]]
        out += [f"    not proven: {flat(x)}" for x in s["notProven"][:10]]
        more = sum(max(0, len(s[k]) - 10) for k in ("incomplete", "proven", "notProven")) + int(s["withheld"])
        if more:
            out.append(f"    and {more} more; --format json lists the first 50 of each")
        if s.get("effect") == "caveat" and s.get("caveat"):
            out.append(f"    a caveat: {flat(s['caveat'])}")
    # G531: said in capitals, because the line above each of these reads like a caveat and is not one.
    out += [f"  UNDETERMINED: {flat(r)}" for r in complete.get("undetermined") or []]
    trusted = complete.get("ifUnprovenTrusted")
    if isinstance(trusted, dict):
        out.append(
            f"  {flat(str(verdict)).upper()} all the same (--accept-unproven): trusting the unproven evidence, the "
            f"report would read '{flat(trusted.get('wouldRead'))}'; {flat(trusted.get('note'))}"
        )
    elif complete.get("undetermined"):
        out.append(
            "  give what is not proven and run again; --accept-unproven also says what the report would read if it "
            "were trusted, and is never better than undetermined"
        )
    return out


def _sensor_lines(sensed: dict[str, Any] | None) -> list[str]:
    from kube_noob.blast_radius import flat

    if sensed is None:
        return []
    out = [
        f"sensor: {sensed['lines']} line(s), {len(sensed['alerts']) + sensed['alertsWithheld']} alert(s); "
        f"{sensed['note']}"
    ]
    out += [f"sensor: {flat(reason)}" for reason in sensed["reasons"]]
    if sensed.get("coverage"):
        out.append(f"sensor coverage: {flat(sensed['coverage'])}")
    witness = sensed.get("canary")
    if witness:
        for s in witness["seen"][:10]:
            out.append(
                f"  canary seen: node '{flat(s['node'])}', pod '{flat(s['pod'])}' at {flat(s['at'])} "
                f"({flat(s['sensor'])})"
            )
        more_seen = max(0, len(witness["seen"]) - 10) + int(witness["seenWithheld"])
        if more_seen:
            out.append(f"  and {more_seen} more canaries; --format json lists the first 50")
        for key, title in (
            ("nodesWithout", "no canary on"),
            ("workloadsOnNodesWithout", "workloads on a node with no canary"),
            ("nodeUnknown", "workloads whose node, or whose every pod's node, the input does not name"),
            ("notRunning", "workloads that run no pod, which no sensor could see (read again when they run)"),
        ):
            listed = witness[key]
            if listed:
                more = max(0, len(listed) - 10) + int(witness[f"{key}Withheld"])
                out.append(
                    f"  {title}: "
                    + ", ".join(f"'{flat(n)}'" for n in listed[:10])
                    + (f" and {more} more" if more else "")
                )
        for s in witness["podsNotExported"][:10]:
            wanted = s["desired"] if s["desired"] is not None else "a number the input does not give"
            out.append(f"  pods not exported: '{flat(s['workload'])}' has {s['exported']} of {flat(wanted)}")
        if witness["auditExecsSetAside"]:
            out.append(
                f"  {witness['auditExecsSetAside']} exec(s) in the audit log ran the canary's no-op and nothing "
                "else: not read as a command run in a pod"
            )
        dropped = {k: n for k, n in witness["notCounted"].items() if n}
        if dropped:
            out.append("  canaries not counted: " + ", ".join(f"{flat(k)} {n}" for k, n in sorted(dropped.items())))
    for a in sensed["alerts"][:10]:
        where = f"pod '{flat(a['pod'])}'" if a["pod"] else "no pod named"
        stock = f", a stock rule read by its name, on {flat(a.get('objective', 'RC-1'))}" if a.get("stock") else ""
        hook = f", kprobe {flat(a['hook'])}" if a.get("hook") else ""
        # G519: what the event shows, on the objective it takes away.
        prim = f": {flat(a['primitive'])}, on {flat(a.get('objective', 'RC-1'))}" if a.get("primitive") else ""
        out.append(
            f"  alert: {flat(a['sensor'])} '{flat(a['rule'])}' ({flat(a['severity'])}{stock}{hook}) in {where} "
            f"at {flat(a['at'])}{prim}"
        )
    more = max(0, len(sensed["alerts"]) - 10) + int(sensed["alertsWithheld"])
    if more:
        out.append(f"  and {more} more alerts; --format json lists the first 50")
    quiet = sensed.get("notedRules") or []
    if quiet:
        more_quiet = int(sensed.get("notedRulesWithheld", 0))
        out.append(
            "  noted, below Warning, and not read as alerts: "
            + ", ".join(f"'{flat(q['rule'])}' x{q['count']}" for q in quiet[:10])
            + (f" and {len(quiet) - 10 + more_quiet} more rules" if len(quiet) > 10 or more_quiet else "")
        )
    kernel = sensed.get("kernel") or {}
    for key, label, field in (
        ("unrecognisedHooks", "kprobe hooks not read for a primitive (each still an alert on RC-1)", "hook"),
        (
            "hostPrimitives",
            "kernel, socket, escape or credential primitives in a process on the node itself, not placed "
            "(undetermined)",
            "what",
        ),
        ("unreadArguments", "known hooks whose arguments could not be read", "what"),
        ("unreadEventKinds", "TracingPolicy event kinds read for no primitive (each still an alert on RC-1)", "kind"),
        (
            "outOfScopePrimitives",
            "node escape primitives in pods this review does not hold (RC-7 undetermined on that node)",
            "what",
        ),
    ):
        listed = kernel.get(key) or []
        if listed:
            withheld = int(kernel.get(f"{key}Withheld", 0))
            out.append(
                f"  {label}: "
                + ", ".join(f"'{flat(x[field])}' x{x['count']}" for x in listed[:10])
                + (f" and {len(listed) - 10 + withheld} more" if len(listed) > 10 or withheld else "")
            )
    for f in sensed.get("flows", [])[:10]:
        out.append(f"  connection out: pod '{flat(f['pod'])}' reached {flat(f['to'])} at {flat(f['at'])} (Hubble)")
    for r in sensed.get("refuted", [])[:10]:
        out.append(
            f"  tripwire fired: '{flat(r['guard'])}' for '{flat(r['workload'])}' in pod '{flat(r['pod'])}' "
            f"at {flat(r['at'])}"
        )
    flows_against = sensed.get("refutedByFlows") or []
    for r in flows_against[:10]:
        out.append(
            f"  {flat(r['assumption'])} {'refuted' if r['state'] == 'refuted' else 'in doubt'} for "
            f"'{flat(r['workload'])}': pod '{flat(r['pod'])}' reached {flat(r['to'])} ({flat(r['verdict'])}, "
            f"{flat(r['at'])}); {flat(r['why'])}"
        )
    extra = max(0, len(flows_against) - 10) + int(sensed.get("refutedByFlowsWithheld") or 0)
    if extra:
        out.append(f"  and {extra} more connection(s) against a NetworkPolicy; --format json lists the first 50")
    for u in (sensed.get("unjudged") or [])[:10]:
        out.append(
            f"  no decision for {flat(u['source'])} {flat(u['field'])} {flat(u['value'])} ({u['count']} record(s))"
        )
    if sensed["unmatched"]:
        out.append("  pods no workload here owns: " + ", ".join(f"'{flat(p)}'" for p in sensed["unmatched"][:10]))
    if sensed.get("outOfScope"):
        out.append(
            f"  {sensed['outOfScope']} alert(s) in namespaces this review did not read: they change no verdict here, "
            "except a node escape primitive, listed above"
        )
    if sensed.get("otherSources"):
        out.append(
            f"  {sensed['otherSources']} alert(s) from other Falco sources (k8saudit, cloud plugins): about the API "
            "or a cloud, not a pod's syscalls; --audit-log reads the API server"
        )
    out += _process_lines(sensed.get("processes"))
    return out


def _process_lines(ran: dict[str, Any] | None) -> list[str]:
    """What ran in each pod against its image and manifest (G515): drift first, then each workload's binaries."""
    from kube_noob.blast_radius import flat

    if not ran:
        return []
    out = [
        f"processes: {ran['events']} exec event(s), {ran['pods']} pod(s), {ran['hostEvents']} on the node itself, "
        f"{ran['outOfScope']} in namespaces this review did not read; {flat(ran['note'])}",
    ]
    out += [f"processes: {flat(reason)}" for reason in ran["reasons"]]
    for lay in ran["imageLayouts"]:
        state = "read whole" if lay["complete"] else "NOT read whole, so an absence from it proves nothing"
        used = "" if lay["matched"] else "; no reviewed pod ran it"
        plat = f" ({flat(lay['platform'])})" if lay["platform"] else ""
        out.append(
            f"  image layout '{flat(lay['layout'])}'{plat} {flat(lay['manifest'])}: {lay['files']} file(s), "
            f"{state}{used}"
        )
        out += [f"    not read: {flat(n)}" for n in lay["notRead"][:6]]
    for w in ran["workloads"][:10]:
        drift = w["drift"]
        out.append(
            f"  what ran in '{flat(w['workload'])}': {len(w['binaries']) + w['binariesWithheld']} binary(ies) in "
            f"{len(w['pods']) + w['podsWithheld']} pod(s)"
        )
        for d in drift[:6]:
            mark = "takes RC-1 away" if d["decides"] else "listed"
            what = f"{flat(d['binary'])}: " if d["binary"] else ""
            out.append(
                f"    drift ({flat(d['kind'])}, {mark}): container '{flat(d['container'])}' of pod "
                f"'{flat(d['pod'])}': {what}{flat(d['what'])}"
            )
        more = max(0, len(drift) - 6) + int(w["driftWithheld"])
        if more:
            out.append(f"    and {more} more drift; --format json lists the first 50")
        for b in w["binaries"][:6]:
            parents = ", ".join(f"'{flat(p)}'" for p in b["parents"]) or "none recorded"
            if b.get("moreParents"):
                parents += " and more not kept"
            out.append(
                f"    ran: '{flat(b['path'])}' in '{flat(b['container'])}' x{b['count']} from {flat(b['from'])}, "
                f"first {flat(b['first'] or 'at an unknown time')}, last {flat(b['last'] or 'at an unknown time')}, "
                f"parents {parents}"
            )
        more = max(0, len(w["binaries"]) - 6) + int(w["binariesWithheld"])
        if more:
            out.append(f"    and {more} more binaries; --format json lists the first 50")
    more = max(0, len(ran["workloads"]) - 10) + int(ran["workloadsWithheld"])
    if more:
        out.append(f"  and {more} more workloads; --format json lists the first 50")
    if ran["noProcessSeen"]:
        silent = ran["noProcessSeen"]
        rest = len(silent) - 10 + int(ran["noProcessSeenWithheld"])
        out.append(
            "  no process seen (not a clean bill: the sensor may not export it): "
            + ", ".join(f"'{flat(r)}'" for r in silent[:10])
            + (f" and {rest} more" if rest > 0 else "")
        )
    if ran["unmatched"]:
        rest = len(ran["unmatched"]) - 10 + int(ran["unmatchedWithheld"])
        out.append(
            "  pods no workload here owns, that ran something: "
            + ", ".join(f"'{flat(p)}'" for p in ran["unmatched"][:10])
            + (f" and {rest} more" if rest > 0 else "")
        )
    return out


def _cloud_lines(clouded: dict[str, Any] | None) -> list[str]:
    from kube_noob.blast_radius import flat

    if not clouded:
        return []
    named = ", ".join(f"'{flat(c)}'" for c in clouded["clusters"]) or "no cluster named"
    held = len(clouded["exchanges"]) + clouded["exchangesWithheld"]
    out = [
        f"cloud: {clouded['records']} record(s) for {named}, {held} "
        f"token exchange(s) for this cluster's accounts; {clouded['note']}"
    ]
    out += [f"cloud: {reason}" for reason in clouded["reasons"]]
    for x in clouded["exchanges"][:10]:
        out.append(
            f"  role held: account '{flat(x['account'])}' assumed {flat(x['role'])} ({flat(x['how'])}) "
            f"at {flat(x['at'])} from {flat(x['from']) or 'an address not recorded'}; {flat(x['lands'])}"
        )
    more = max(0, len(clouded["exchanges"]) - 10) + int(clouded["exchangesWithheld"])
    if more:
        out.append(f"  and {more} more exchanges; --format json lists the first 50")
    if clouded["unmatched"]:
        out.append(
            "  accounts no reviewed workload runs as, that held a role: "
            + ", ".join(f"'{flat(a)}'" for a in clouded["unmatched"][:10])
        )
    if clouded["refused"]:
        out.append(f"  {clouded['refused']} exchange(s) the cloud refused: they held nothing")
    if clouded["otherClusters"]:
        out.append(
            f"  {clouded['otherClusters']} exchange(s) for other clusters, which change no verdict here; check that "
            "--cloud-cluster is not one of them: "
            + ", ".join(f"'{flat(c)}'" for c in clouded["otherClusterNames"][:10])
        )
    if clouded["outOfScope"]:
        out.append(f"  {clouded['outOfScope']} exchange(s) in namespaces this review did not read")
    return out


def render_text(report: dict[str, Any]) -> list[str]:
    """The report as lines: the verdict, what was not evaluated, the evidence read, then each workload."""
    from kube_noob.blast_radius import flat

    # With a receipt check the top-level exit code is the gate's, which the receipt's line above this one says; this
    # line says the assessment's own, by name (G517 rt23 H3).
    exit_said = (
        f"assessment exit {report['assessmentExitCode']}"
        if "assessmentExitCode" in report
        else f"exit {report['exitCode']}"
    )
    lines = [
        f"containment: {report['verdict']} ({exit_said}) for {report['input']['workloads']} workload(s)",
        "accepted assumptions: " + (", ".join(report["profile"]["accepted"]) or "none"),
    ]
    for w in report["profile"].get("withheld", []):
        lines.append(f"accepted and set aside: {flat(w['assumption'])}: {flat(w['reason'])}")
    if report["profile"]["boundary"]:
        lines.append("declared inside the boundary: " + ", ".join(flat(b) for b in report["profile"]["boundary"]))
    for entry in report["profile"]["boundaryUnused"]:
        lines.append(f"boundary entry that matched nothing: '{flat(entry)}'")
    lines += [f"not evaluated: {flat(n)}" for n in report["notEvaluated"]]
    inp = report["input"]
    if inp["refused"] or inp["notRead"]:
        lines.append(f"input: {len(inp['refused'])} object(s) refused, {len(inp['notRead'])} not read")
    lines += _evidence_lines(report.get("evidence"))
    lines += _runtime_lines(report["runtime"])
    lines += _sensor_lines(report.get("sensors"))
    lines += _cloud_lines(report.get("cloud"))
    lines += _completeness_lines(report.get("evidenceCompleteness"), report.get("verdict"))
    # Worst first, and every contained workload on one line: at a thousand workloads the ones to act on came last,
    # between hundreds that need nothing (G502). Nothing that is not contained is ever folded away.
    rank = {"not-contained": 0, "contradicted": 1, "undetermined": 2, "contained": 3}
    counts: dict[str, int] = {}
    for w in report["workloads"]:
        counts[w["verdict"]] = counts.get(w["verdict"], 0) + 1
    if counts:
        lines.insert(
            1,
            "workloads: "
            + ", ".join(f"{counts[v]} {v}" for v in sorted(counts, key=lambda v: rank.get(v, -1)) if counts[v]),
        )
    worst = min((rank.get(w["verdict"], -1) for w in report["workloads"]), default=None)
    if worst is not None and rank.get(report["verdict"], -1) < worst:
        lines.append(
            f"the report is {report['verdict']} although no workload is: something given could not all be read "
            "(the lines above say what); fix that and run again"
        )
    ordered = sorted(report["workloads"], key=lambda w: (rank.get(w["verdict"], -1), str(w["workload"])))
    held = [w for w in ordered if w["verdict"] == "contained"]
    for w in ordered:
        if w["verdict"] == "contained":
            continue
        lines.append("")
        objectives = ", ".join(f"{k} {v}" for k, v in w["objectives"].items())
        # Quoted: a name is input, and an unquoted one could print a line that reads like a verdict.
        lines.append(f"'{flat(w['workload'])}': {w['verdict']} ({objectives})")
        led = w["ledger"]
        # One line per change, not per path: a field several paths rest on is one thing to do (G504).
        shown_fields: set[str] = set()
        for c in led["cut"]:
            if c["field"] in shown_fields or len(shown_fields) >= 10:
                continue
            shown_fields.add(c["field"])
            also = f", which closes {c['closes']} of these paths" if int(c.get("closes", 1)) > 1 else ""
            lines.append(f"  path out: {flat(c['path'])}  [change {flat(c['field'])}{also}]")
        if led["accept"]:
            lines.append("  accept in the profile, if true: " + ", ".join(flat(a) for a in led["accept"]))
        for s in led["supply"][:10]:
            lines.append(f"  not determined: {flat(s['path'])}  [{flat(s['field'])}]")
        more = len(led["cut"]) + len(led["supply"]) - len(shown_fields) - min(10, len(led["supply"]))
        more += int(led.get("cutWithheld", 0)) + int(led.get("supplyWithheld", 0))
        if more > 0:
            lines.append(f"  and {more} more; --format json lists them")
    if held:
        lines.append("")
        names = ", ".join(f"'{flat(w['workload'])}'" for w in held[:10])
        rest = f" and {len(held) - 10} more" if len(held) > 10 else ""
        lines.append(f"contained: {len(held)} workload(s): {names}{rest}")
    return lines
