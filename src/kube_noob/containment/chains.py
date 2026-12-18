"""Steps that look like one intrusion (G512): the runtime readers' evidence, joined by the pod that took each step.

`runtime.judge` makes each audit event its own reason -- somebody entered a pod, its token was used from somewhere
else, it wrote a RoleBinding -- and the sensor and cloud readers add theirs. Each is right on its own, and none says
that four of them are one pod being used by one intruder. This reader says so, and only where identity proves it:

- **Steps are joined by identity, never by time.** A bound token names its pod and the pod's UID (`user.extra`); two
  token steps join when both carry the same pod UID, else when they carry the same pod name and ServiceAccount. Two
  pods of one name with different UIDs -- a StatefulSet's pod recreated, or one name reused -- are two pods. An exec or
  a sensor alert names only the pod, so it joins the one pod of that name whose token took a step, and is listed as
  ``unlinked`` when two did. A CloudTrail exchange names only the ServiceAccount (and only one the cloud reader
  attributed to this cluster), so it joins the one pod that ran as that account, and is ``unlinked`` when two did.
- **A chain is two or more different steps** (entered, recon, token away, escalate, cloud) of one pod. Ten writes of
  one pod are one step, already on the verdict by themselves.
- **A chain takes RC-2 away, undetermined,** from each reviewed workload owning the pod; every step keeps its own edge.
  A sequence read from logs proves that the steps were taken with one pod's identity, not what they reached.
- **A proven chain holds RC-2: not contained, exit 1 (G537).** Proven is :func:`proof`: the chain is ``ordered``
  (every step timed, in the order an intrusion takes them) and at least one step is a direct observation of
  compromise of that pod -- an exec, attach or port-forward into it (through the API server or its kubelet), a Falco
  alert at Error or above naming it, or its token used from an address that is neither its own nor its node's. An
  attack that was seen is a verdict reached: a source that cannot show it lost nothing may be MISSING events, which
  does not make the events it holds false, so an unproven source never turns a proven chain back into undetermined.
- **Recon alone changes nothing.** Operators and controllers ask the API server what they may do every day; a pod that
  only did that is listed under ``recon``.
- **Order is reported, never assumed.** ``ordered`` is false when a step has no time or the steps did not happen in
  the order an intrusion takes them; the chain is listed either way.

Nothing here classifies an event: which request entered a pod, minted a token or wrote what the verdict rests on is
`runtime`'s answer, read through its own helpers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.containment import enums, runtime
from kube_noob.containment.cloud import CloudLog
from kube_noob.containment.model import Edge, Source
from kube_noob.containment.sensors import SensorLog

BASIS = "audit events, sensor alerts and cloud records joined by pod identity, as read by kube_noob.containment.chains"
NOTE = (
    "steps are joined by the pod's identity (its UID, else its name and ServiceAccount), never by time; a log that "
    "shows no sequence is not evidence that none happened"
)
MAX_LISTED = 50
#: How many steps one chain lists before it says how many more there are.
MAX_STEPS = 20
#: Requests the authorizer refused, this many within the window, are a pod finding out what it may do.
RECON_FORBIDDEN = 3
RECON_WINDOW = timedelta(minutes=10)
#: The order an intrusion takes them in.
STAGES = ("entered", "recon", "token away", "escalate", "cloud")
_RANK = {s: i for i, s in enumerate(STAGES)}
_REVIEWS = frozenset({"selfsubjectrulesreviews", "selfsubjectaccessreviews"})
#: Ways into a pod that put somebody's commands or connections inside it: a direct observation of compromise (G537).
#: A request proxied to its ports and an ephemeral container are still an entry, and observe no compromise alone.
SEEN_INSIDE = frozenset({"exec", "attach", "portforward"})
#: The kubelet paths that are the same ways in (``nodes/proxy``); its ``checkpoint`` copies memory out, and is not.
_SEEN_KUBELET = frozenset({"run", "exec", "attach"})
#: Falco priorities at Error or above, as Falco ranks them (enums.FALCO_PRIORITY): an alert, not a notice (G537).
SEEN_FALCO = frozenset(
    p.lower() for p in enums.FALCO_PRIORITY.upstream[: enums.FALCO_PRIORITY.upstream.index("Error") + 1]
)


@dataclass(frozen=True)
class _Step:
    stage: str
    when: datetime | None
    at: str
    what: str
    #: How the step names its pod: "pod uid", "pod name and account", "pod name" or "account".
    link: str
    #: A direct observation of compromise of this pod (G537): what :func:`proof` counts.
    seen: bool = False

    def key(self) -> tuple[Any, ...]:
        """Time first, a step with none last; then the order an intrusion takes them; then the text."""
        return (
            self.when is None,
            self.when or datetime.min,
            _RANK[self.stage],
            self.at,
            self.what,
            self.link,
            not self.seen,
        )

    def entry(self) -> dict[str, Any]:
        return {"step": self.stage, "at": self.at or None, "what": self.what, "link": self.link}


#: (namespace, pod, ServiceAccount, pod UID): one pod, as its bound token names it. The UID may be empty.
_Pod = tuple[str, str, str, str]


def _bound(e: runtime.Event) -> _Pod | None:
    account, pod, uid = e.token
    if not pod:
        return None
    ns, _, sa = account.removeprefix("system:serviceaccount:").partition(":")
    return ns, pod, sa, uid


def _seen_inside(e: runtime.Event) -> bool:
    """An exec, attach or port-forward into a pod, by the API server or by its kubelet (G537)."""
    if e.resource == "pods" and not e.group:
        return e.sub in SEEN_INSIDE
    if e.resource == "nodes" and e.sub == "proxy":
        return runtime._kubelet_path(e).split("/", 1)[0] in _SEEN_KUBELET
    return False


def proof(steps: list[_Step]) -> list[str]:
    """What proves this chain (G537): the direct observations of compromise among ``steps``, when the chain has two
    or more kinds of step, every step timed and in the order an intrusion takes them; else nothing. The one predicate
    the edge's state and every renderer's word are read from."""
    if len({s.stage for s in steps}) < 2 or not _ordered(steps):
        return []
    return [s.what for s in steps if s.seen]


def _ordered(steps: list[_Step]) -> bool:
    """Counted, not `all()`: an empty chain must never read as in order."""
    untimed = sum(1 for s in steps if s.when is None)
    backwards = sum(1 for a, b in pairwise(steps) if _RANK[a.stage] > _RANK[b.stage])
    return len(steps) >= 2 and untimed == 0 and backwards == 0


def _forbidden(e: runtime.Event) -> bool:
    return e.code == 403 or e.decision == "forbid"


#: What a pod's token creates or changes that runs code: in ANY namespace, reviewed or not (rt19 H2). A pod made in
#: kube-system by a reviewed pod's token is a step, though no reviewed workload's verdict rests on kube-system.
_RUNS_CODE = frozenset({"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs"})


def _escalates(e: runtime.Event, w: runtime._Workloads) -> bool:
    """A write `runtime` reads as one the verdict rests on, a token minted, a certificate asked for, or something that
    runs code created or changed in any namespace (G512, rt19 H2)."""
    if e.refused or runtime._entering(e) is not None or e.verb not in runtime._WRITES:
        return False
    csr = e.group == "certificates.k8s.io" and e.resource == "certificatesigningrequests" and not e.sub
    runs = e.resource in _RUNS_CODE and e.verb in {"create", "update", "patch"} and e.sub in {"", "ephemeralcontainers"}
    return (csr and e.verb == "create") or runs or runtime._minted(e) or bool(runtime._touches(e, w))


def _reads_elsewhere(e: runtime.Event, own_ns: str) -> bool:
    """Secrets read by a pod's token in a namespace that is not its own (rt19 H2): a step towards another identity."""
    return (
        not e.refused
        and e.resource == "secrets"
        and not e.group
        and e.verb in {"get", "list", "watch"}
        and bool(e.ns)
        and e.ns != own_ns
    )


def _burst(found: list[runtime.Event], link: str) -> _Step | None:
    """RECON_FORBIDDEN refused requests within RECON_WINDOW of the first of them. A request with no time cannot be
    shown to be outside the window, so it counts in every one."""
    undated = sum(1 for e in found if e.when is None)
    dated = sorted((e for e in found if e.when is not None), key=lambda e: (e.when, e.at))
    times = [e.when for e in dated if e.when is not None]
    best, first, end = 0, None, 0
    for i, start in enumerate(times):
        end = max(end, i)
        while end + 1 < len(times) and times[end + 1] - start <= RECON_WINDOW:
            end += 1
        if end - i + 1 > best:
            best, first = end - i + 1, dated[i]
    if best + undated < RECON_FORBIDDEN:
        return None
    minutes = int(RECON_WINDOW.total_seconds()) // 60
    what = f"{best + undated} requests refused by the authorizer within {minutes} minutes"
    return _Step("recon", first.when if first else None, first.at if first else "", what, link)


def read(
    log: runtime.Log,
    sites: list[tuple[str, Any]],
    *,
    sensors: SensorLog | None = None,
    cloud_log: CloudLog | None = None,
    clusters: tuple[str, ...] = (),
    nodes: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, list[Edge]], dict[str, Any]]:
    """(workload -> the RC-2 edges its chains add, the report's chain fields for the `runtime` section)."""
    from kube_noob.containment import cloud

    w = runtime._Workloads(sites)
    token_steps: dict[_Pod, list[_Step]] = {}
    pod_steps: dict[tuple[str, str], list[_Step]] = {}
    refused: dict[_Pod, list[runtime.Event]] = {}

    def by_token(who: _Pod, step: _Step) -> None:
        token_steps.setdefault(who, []).append(step)

    for e in log.events:
        inside = runtime._entering(e)
        who = _bound(e)
        if inside is not None and not e.refused:
            ns, pod = inside
            pod_steps.setdefault((ns, pod), []).append(
                _Step("entered", e.when, e.at, f"{e.user} {runtime._how(e)}", "pod name", _seen_inside(e))
            )
            if who is not None:
                # A pod's token entering ANOTHER pod is that token's pod moving sideways (rt19 M4).
                link = "pod uid" if who[3] else "pod name and account"
                by_token(who, _Step("escalate", e.when, e.at, f"{runtime._how(e)} pod {ns}/{pod}", link))
        if who is None:
            continue
        link = "pod uid" if who[3] else "pod name and account"
        if _reads_elsewhere(e, who[0]):
            by_token(who, _Step("escalate", e.when, e.at, f"{e.verb} {e.what} (another namespace)", link))
        if e.group == "authorization.k8s.io" and e.resource in _REVIEWS and e.verb == "create":
            by_token(who, _Step("recon", e.when, e.at, f"asked the API server what it may do ({e.resource})", link))
        if _forbidden(e):
            refused.setdefault(who, []).append(e)
        # A write from before the input was collected is already in it, as `judge` reads writes (rt19 M1).
        if _escalates(e, w) and runtime._after(log, e):
            by_token(who, _Step("escalate", e.when, e.at, f"{e.verb} {e.what}", link))
    # Only a token PROVEN used away is a step. A use nobody could compare is an unknown, which G509 already puts on
    # the verdict; as a step it would join every pod a restart or a missing export left uncompared to its own writes.
    # The same comparison `runtime.judge` makes, with what corroborates a pod's address (G542): a pod whose exported
    # address the input contradicts is no step, since where its token belongs is not known.
    endpoints = sensors.endpoints if sensors is not None else None
    away, *_ = runtime._token_away(log, w, nodes or (), endpoints)
    for e, _ns, _pod in away:
        who = _bound(e)
        if who is not None:
            what = f"its token was used from {e.source}, which is neither the pod's address nor its node's"
            link = "pod uid" if who[3] else "pod name and account"
            by_token(who, _Step("token away", e.when, e.at, what, link, seen=True))
    for who, forbidden in refused.items():
        step = _burst(forbidden, "pod uid" if who[3] else "pod name and account")
        if step is not None:
            by_token(who, step)
    for a in sensors.alerts if sensors is not None else []:
        if a.pod and a.ns:
            what = f"{a.sensor} rule '{a.rule}' ({a.severity}) fired in the pod"
            seen = a.sensor == "falco" and a.severity.strip().lower() in SEEN_FALCO
            pod_steps.setdefault((a.ns, a.pod), []).append(
                _Step("entered", runtime._time(a.at), a.at, what, "pod name", seen)
            )
    cloud_steps: dict[tuple[str, str], list[_Step]] = {}
    if cloud_log is not None:
        used = cloud.split(cloud_log, clusters)[0]
        for x in used:
            what = f"AWS IAM role {x.role or '(role not recorded)'} assumed ({x.how}, CloudTrail)"
            cloud_steps.setdefault((x.ns, x.sa), []).append(_Step("cloud", runtime._time(x.at), x.at, what, "account"))

    # Which pods there are: a token step with a UID is that pod; one without joins the one pod of its name and account
    # that has a UID, stands for its own when there is none, and is unlinked when there are two.
    pods: dict[_Pod, list[_Step]] = {}
    unlinked: list[dict[str, Any]] = []
    # Every Pod the input holds is a pod an entry or a cloud role can join, whether or not its token made a request
    # (rt19 H1: an exec into a pod that never called the API, beside a role its account took, was no chain).
    called = {k[:3] for k in token_steps}
    for _ref, site in sites:
        if site.obj.get("kind") == "Pod":
            sa = str(site.spec.get("serviceAccountName") or site.spec.get("serviceAccount") or "default")
            uid = str((site.obj.get("metadata") or {}).get("uid") or "")
            key = (ap._ns(site.obj), ap._name(site.obj), sa, uid)
            if key[:3] not in called:
                pods.setdefault(key, [])
    with_uid = sorted(k for k in token_steps if k[3])
    for k in with_uid:
        pods[k] = list(token_steps[k])
    for k in sorted(k for k in token_steps if not k[3]):
        ns, pod, sa, _ = k
        same = [p for p in with_uid if p[:3] == (ns, pod, sa)]
        if len(same) == 1:
            pods[same[0]].extend(token_steps[k])
        elif not same:
            pods[k] = list(token_steps[k])
        else:
            why = f"{len(same)} pods of this name ran as this account (different UIDs), so which one took it is unknown"
            unlinked += [_unlinked(f"{ns}/{pod}", f"{ns}/{sa}", s, why) for s in token_steps[k]]
    for (ns, pod), steps in sorted(pod_steps.items()):
        same = [p for p in pods if p[:2] == (ns, pod)]
        if len(same) == 1:
            pods[same[0]].extend(steps)
        elif same:
            why = (
                f"{len(same)} pods of this name used their tokens (different UIDs or accounts), so which was meant is "
                "unknown"
            )
            unlinked += [_unlinked(f"{ns}/{pod}", "", s, why) for s in steps]
    for (ns, sa), steps in sorted(cloud_steps.items()):
        same = [p for p in pods if (p[0], p[2]) == (ns, sa)]
        # Every reviewed workload that runs as the account is a candidate too, not only pods that called the API: one
        # pod with a token step beside another workload of the account blamed the wrong one (rt19 H1).
        running = set(w.by_account.get((ns, sa), []))
        theirs = {r for p in same for r in w.of_pod(p[0], p[1])}
        if len(same) == 1 and running <= theirs:
            pods[same[0]].extend(steps)
        elif same or running:
            n = max(len(same), len(running | theirs))
            why = f"{n} pods or workloads run as this account, and the cloud record names only the account"
            unlinked += [_unlinked("", f"{ns}/{sa}", s, why) for s in steps]

    chains: list[dict[str, Any]] = []
    recon: list[dict[str, Any]] = []
    edges: dict[str, list[Edge]] = {}
    for (ns, pod, sa, uid), found in sorted(pods.items()):
        steps = _distinct(found)
        stages = {s.stage for s in steps}
        if stages == {"recon"}:
            recon += [
                {"pod": f"{ns}/{pod}", "account": f"{ns}/{sa}", "uid": uid or None, "at": s.at or None, "what": s.what}
                for s in steps
            ]
            continue
        if len(stages) < 2:
            continue
        ordered = _ordered(steps)
        proven = proof(steps)
        sequence = [s.stage for i, s in enumerate(steps) if i == 0 or steps[i - 1].stage != s.stage]
        # The pod's own workload is the one that runs as the token's account (rt19 M2); a pod name that only looks
        # like another workload's keeps every match, so a mismatch blames too many, never none.
        placed = w.of_pod(ns, pod)
        owners = [r for r in placed if r in w.by_account.get((ns, sa), [])] or placed
        chains.append(
            {
                "pod": f"{ns}/{pod}",
                "account": f"{ns}/{sa}",
                "uid": uid or None,
                "workloads": owners,
                "sequence": sequence,
                "steps": [s.entry() for s in steps[:MAX_STEPS]],
                "stepsWithheld": max(0, len(steps) - MAX_STEPS),
                "ordered": ordered,
                # G537: seen in the pod, in order -- the workload is not contained, whatever else is unproven.
                "proven": bool(proven),
                "provenBy": proven[:MAX_STEPS],
            }
        )
        dst = f"running:attack sequence on pod {pod}: " + " -> ".join(sequence)
        if not ordered:
            dst += " (a step has no time, or they did not happen in this order)"
        first = next((s.at for s in steps if s.at), "(no time)")
        for ref in owners:
            source = Source("export", log.digest, f"attack sequence from {first}")
            state = "holds" if proven else "undetermined"
            edges.setdefault(ref, []).append(Edge(f"workload:{ref}", dst, "can", state, source, BASIS))
    # Worst first: the most kinds of step, then by pod, account and UID.
    chains.sort(key=lambda c: (-len(set(c["sequence"])), c["pod"], c["account"], c["uid"] or ""))
    recon.sort(key=lambda r: (r["pod"], r["account"], r["uid"] or "", r["at"] or "", r["what"]))
    unlinked.sort(key=lambda u: (u["pod"], u["account"], u["step"], u["at"] or "", u["what"]))
    return edges, {
        "chains": chains[:MAX_LISTED],
        "chainsWithheld": max(0, len(chains) - MAX_LISTED),
        "recon": recon[:MAX_LISTED],
        "reconWithheld": max(0, len(recon) - MAX_LISTED),
        "unlinked": unlinked[:MAX_LISTED],
        "unlinkedWithheld": max(0, len(unlinked) - MAX_LISTED),
        "chainNote": NOTE,
    }


def _distinct(found: list[_Step]) -> list[_Step]:
    """One step per stage and description, at its earliest; in time order, untimed last."""
    first: dict[tuple[str, str], _Step] = {}
    for s in found:
        k = (s.stage, s.what)
        if k not in first or s.key() < first[k].key():
            first[k] = s
    return sorted(first.values(), key=_Step.key)


def _unlinked(pod: str, account: str, s: _Step, why: str) -> dict[str, Any]:
    return {"pod": pod, "account": account, "step": s.stage, "at": s.at or None, "what": s.what, "why": why}
