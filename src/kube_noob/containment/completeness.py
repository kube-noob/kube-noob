"""Whether the runtime evidence given to `posture contain` is all of it (G528).

Evidence can only take a verdict away, and a file that shows nothing is not evidence that nothing happened. One
reason a file shows nothing is that what wrote it was dropping: an audit policy that leaves a stage out, a rotated
audit file nobody passed, a Falco that lost syscalls from a full buffer, a Tetragon that throttled a cgroup. Each
reader already refuses to rest a verdict on what it can see was lost. This module says, per source, the three things
a reviewer needs side by side:

- ``incomplete``: what the source itself shows was lost. Each is a reason the report is undetermined, and is listed
  under the source's own ``reasons`` too; this is the same list, never a second opinion.
- ``proven``: each check that was made and passed, with what it covered. Nothing wider than the check.
- ``notProven``: what no record in the file could show either way, and why -- what to give, or what to turn on.
  Its last lines, repeated under ``neverShown``, are what no file of that source can show, whatever is given.

``state`` is ``incomplete`` when anything was lost; else, for a source no file of which could pass any check
(:data:`FAILABLE_CHECKS`), ``unprovable``; else ``unproven`` when a check that a better file would have passed could
not be made, or when no check passed at all; else ``no gap found``. It is never "complete": every source here has a
way to lose events that it does not write down, and each says which (``neverShown``).

G531: ``unproven`` used to change no verdict, on the ground that no verdict rested on the file. One did. An objective
that reads `contained` in a report given an audit log is contained *as far as that log shows*, and a log too sparse to
have a hole found in it shows nothing. So an unproven source that an objective the report passed reads
(:data:`READS`, :func:`rely`) leaves the report undetermined, naming the source and the first line it could not
prove. An unproven source no passed objective reads stays a caveat, said and changing nothing. So does an
``unprovable`` one, always: giving a file that no file could have bettered must not read worse than giving none, or
the evidence is withheld. What it shows was lost, and every event in it, still take a verdict away.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from kube_noob.containment import enums, runtime
from kube_noob.containment.cloud import CloudLog
from kube_noob.containment.sensors import SensorLog

MAX_LISTED = 50
NOTE = (
    "no source is ever reported complete: 'no gap found' means each check under proven passed, and nothing wider; "
    "what is under notProven is not a pass, and an unproven source that an objective the report passed reads leaves "
    "the report undetermined; an unprovable source has no check a file can pass, and is a caveat"
)
INCOMPLETE, UNPROVEN, NO_GAP = "incomplete", "unproven", "no gap found"
#: The state of a source with no check a file can fail, when it shows no loss (G531): never ``unproven``.
UNPROVABLE = "unprovable"
#: Whether any file of the source could pass, or fail, a check that it lost nothing. The audit log can (a rhythm with
#: no hole, the window, the policy), Falco can (two metrics snapshots counting no drop, or a canary), Tetragon can (a
#: canary seen on the node). Hubble and CloudTrail cannot: Hubble writes a record when its own queue overflows and none
#: for a flow it was never handed, and CloudTrail's digest files are not read. A source with none is never
#: ``unproven``: it is ``unprovable``, a caveat that changes no verdict, and negative evidence only -- its losses and
#: its events take a verdict away, and its silence adds nothing. A source given a check here must fail it somewhere.
FAILABLE_CHECKS: dict[str, bool] = {
    "audit-log": True,
    "falco": True,
    "tetragon": True,
    "hubble": False,
    # A flow log of policy decisions: no record in either says what it did not log (rt37 M2).
    "gke": False,
    "ovn": False,
    "cloud-events": False,
}
#: What the report says beside an unprovable source.
NEGATIVE_ONLY = (
    "supplied, and no file of this source can be shown to have no gap: it is negative evidence only -- what it shows "
    "was lost or happened takes a verdict away, and its silence neither holds a verdict up nor takes one away"
)
#: Which objectives each source's reader can take away from a workload: the only assertions that source's silence can
#: be holding up (G531). Read from the readers, and `tests/test_containment_unproven_evidence.py` holds each row to
#: the objective ids its reader's module names:
#:
#: - ``audit-log``: `runtime.judge` and `runtime._touches` (an exec, attach, port-forward or proxy into a pod -- every
#:   value `enums.POD_SUBRESOURCE` decides `enters`, any verb -- and a kubelet proxy are RC-1; a token minted or
#:   used from elsewhere, an impersonation, a write to RBAC or a CSR approval are RC-2, RC-3 and RC-5; a write to a
#:   network policy, or a workload the input does not hold, is RC-4; a write to an admission control, a namespace or
#:   an APIService is RC-5; a write to a cloud identity kind is RC-8), and
#:   `chains.read`, which needs the audit log and takes RC-2 away.
#: - ``falco``: `assess._sensed` (an alert in a reviewed pod is RC-1, a network rule or a pod the input does not hold
#:   RC-4, a credential read RC-3, a node-escape primitive or a tripwire RC-7 and RC-1) and `canary.witness` (RC-1).
#: - ``tetragon``: the same alerts and primitives from kprobes, `processes.judge` (what ran against the image, RC-1;
#:   a process in a pod the input does not hold, RC-4) and `sensors.namespace_drift` (RC-7).
#: - ``hubble``, ``gke`` (Dataplane V2 policy logging) and ``ovn`` (OVN-Kubernetes ACL logging): flows only, RC-4.
#: - ``cloud-events``: `assess._clouded`, RC-8 only. RC-8 is not a required objective: a workload nothing reported it
#:   for carries no RC-8 assertion, so there the trail is read by nothing the report passed.
#:
#: RC-6 is in no row: it is evidence-only and decides nothing.
READS: dict[str, tuple[str, ...]] = {
    "audit-log": ("RC-1", "RC-2", "RC-3", "RC-4", "RC-5", "RC-8"),
    "falco": ("RC-1", "RC-3", "RC-4", "RC-7"),
    "tetragon": ("RC-1", "RC-3", "RC-4", "RC-7"),
    "hubble": ("RC-4",),
    "gke": ("RC-4",),
    "ovn": ("RC-4",),
    "cloud-events": ("RC-8",),
}
#: What the report says beside the state it would have had with ``--accept-unproven``: never a verdict.
NOT_A_VERDICT = "not a verdict: what the report would read if every unproven source were trusted to have lost nothing"


def not_a_verdict(state: str, exit_code: int) -> str:
    """The note beside ``ifUnprovenTrusted``, naming the verdict the report has (rt37 M1: beside a proven path out it
    said "the verdict is undetermined and the exit code is 5" on a report that was not-contained, exit 1)."""
    return f"{NOT_A_VERDICT}; the verdict is {state} and the assessment's exit code is {exit_code}"


#: The sensors whose own records of loss are read, and what each can never show in its exported file.
_SENSOR_BLIND = {
    "falco": "what Falco dropped before its first metrics snapshot, after its last, or before a restart reset its "
    "counters, and any event the kernel never offered it: a snapshot counts the drops of the Falco that wrote it, "
    "between the snapshots given",
    "tetragon": "what the kernel ring buffer lost: Tetragon counts it in its Prometheus metrics "
    "(tetragon_observer_ringbuf_events_lost_total, tetragon_bpf_missed_events_total) and writes no record of it "
    "in the exported JSON, so a Tetragon file can show a loss and never that there was none",
    "hubble": "that no flow was lost: Hubble writes a lost_events record when its own queue overflows, and none "
    "for a flow the datapath never handed it, one its export allow or deny filters left out, or flows a monitor "
    "aggregation setting folded into one",
    "gke": "that every connection was logged: Dataplane V2 policy logging writes a record only for a connection a "
    "NetworkPolicy decided, only where logging is turned on for that decision, and none for an entry it did not write",
    "ovn": "that every connection was logged: OVN-Kubernetes writes an ACL line only for namespaces whose ACL logging "
    "is turned on, under a rate limit, and writes nothing about a line the limit dropped",
}
_SENSORS = ("falco", "tetragon", "hubble", "gke", "ovn")


def _state(name: str, incomplete: list[str], proven: list[str], not_proven: list[str]) -> str:
    """``not_proven``: the checks a better file would have passed, without what no file can show. A source that has
    such checks and passed none found no gap because it looked for none: unproven, never "no gap found". One that has
    none at all is unprovable, never unproven (G531)."""
    if incomplete:
        return INCOMPLETE
    if not FAILABLE_CHECKS[name]:
        return UNPROVABLE
    return UNPROVEN if not_proven or not proven else NO_GAP


def _source(
    name: str, incomplete: list[str], proven: list[str], not_proven: list[str], never: list[str], **more: Any
) -> dict[str, Any]:
    """``never``: what no file of this source can show, whatever is given. Listed last under ``notProven`` and again
    under ``neverShown``; alone, and beside a check that passed, it does not make the source unproven."""
    said = [*not_proven, *never]
    return {
        "source": name,
        "state": _state(name, incomplete, proven, not_proven),
        "failableChecks": FAILABLE_CHECKS[name],
        "proven": proven[:MAX_LISTED],
        "notProven": said[:MAX_LISTED],
        "neverShown": never[:MAX_LISTED],
        # How many of notProven, from its start, are checks a better file would have passed (rt37 L1).
        "failedChecks": min(len(not_proven), MAX_LISTED),
        "incomplete": incomplete[:MAX_LISTED],
        "withheld": sum(max(0, len(x) - MAX_LISTED) for x in (incomplete, proven, said)),
        **more,
    }


def _file(name: str) -> str:
    return f"file {name}" if name else "the log"


def audit(log: runtime.Log) -> dict[str, Any]:
    """The API audit log, file by file: its window, its holes, its cut lines, and what its policy leaves unwritten."""
    incomplete = list(log.reasons)
    proven: list[str] = []
    not_proven: list[str] = []
    window, holes = log.window, log.holes
    since = log.since.timestamp() if log.since is not None else None
    files: list[dict[str, Any]] = []

    def secs(value: float) -> str:
        return f"{value:.3g} s" if value < 100 else runtime._span(value)

    for sp in log.spans:
        mine, median, least, longest = sp.window, sp.median, sp.threshold, sp.longest
        files.append(
            {
                "file": sp.name,
                "events": len(sp.times),
                "undated": sp.undated,
                "from": runtime._shown(mine[0]) if mine else None,
                "to": runtime._shown(mine[1]) if mine else None,
                "medianIntervalSeconds": round(median, 6) if median is not None else None,
                # The silence that is a hole in this file: None when it has no rhythm, so none was looked for.
                "silenceThresholdSeconds": round(least, 3) if least is not None else None,
                "longestSilenceSeconds": round(longest, 3) if longest is not None else None,
            }
        )
        if sp.undated:
            # In no window, and filling no silence: never a pass, whatever the dated events show (rt36 H2).
            not_proven.append(
                f"when {sp.undated:,} event(s) of {_file(sp.name)} were written: they carry no time, or one that is "
                "not RFC 3339 with a zone, so they are in no window and whether they fall in a silence cannot be told"
            )
        if mine is None:
            if sp.undated:
                not_proven.append(
                    f"that {_file(sp.name)} has no hole, or covers any time at all: none of its events is dated"
                )
            continue
        if (
            least is not None
            and longest is not None
            and median is not None
            and not sp.holes(since)
            and not sp.node_holes(since)
        ):
            beside = f", {longest / median:,.1f} times its median interval of {secs(median)}" if median else ""
            proven.append(
                f"{_file(sp.name)}: no silence longer than {least:.0f} s among {len(sp.times):,} event(s) from "
                f"{runtime._shown(mine[0])} to {runtime._shown(mine[1])}; its longest is {secs(longest)}{beside}"
                + (", counted from when the input was collected" if since is not None else "")
            )
        elif median is None:
            distinct = len(sp.instants)
            # Lines that share a time are one instant: 120 lines at three times are three (rt37 H3).
            at = f" at {distinct:,} different time(s)" if distinct != len(sp.times) else ""
            not_proven.append(
                f"that {_file(sp.name)} has no hole: {len(sp.times):,} dated event(s){at} are too few to tell a "
                f"silence from a quiet cluster (a rhythm is read from {runtime.GAP_MIN_EVENTS} or more different "
                "times)"
            )
        elif least is None:
            not_proven.append(
                f"that {_file(sp.name)} has no hole: its median interval is {secs(median)}, over the "
                f"{runtime.RHYTHM_CEILING:g} s an API server's own traffic keeps a log under, so it is too sparse or "
                f"filtered for a silence to mean anything (its longest is {runtime._span(longest or 0.0)})"
            )
    if log.total and not log.unread:
        proven.append("every line was read as an audit event, and none stops in the middle of one")
    if log.total and not log.dated and not log.undated:
        not_proven.append("that the log has no hole: no event in it could be dated")
    if log.since is None:
        not_proven.append(
            "that the log covers the time since the manifests were collected: no --collected-at says when that was"
        )
    elif log.first is not None and log.last is not None and log.first < log.since < log.last:
        after = (log.last - log.since).total_seconds()
        proven.append(
            f"the log begins before the input was collected and goes on for {runtime._span(after)} after it; "
            "nothing later than its last event is in it"
        )
    elif log.first is not None and log.last is not None and log.first <= log.since <= log.last:
        # Ending (or beginning) at that very moment covers nothing after it (rt36 M1).
        not_proven.append(
            "that the log covers any time after the input was collected: it begins or ends at that moment"
        )
    if log.blind is None:
        not_proven.append(
            "which requests the API server wrote at all: the audit policy was not given (--audit-policy), and a "
            "policy that writes no exec leaves the same quiet log as a cluster where nobody ran one"
        )
    elif not log.blind and not log.policy_unread:
        proven.append(
            "the audit policy writes every request the verdict relies on the log to show, for every user and "
            "namespace, at Metadata or above and at a stage this reader keeps"
        )
    proven += log.policy_notes
    never = [
        "that one file holds one API server's log: several servers' events merged into one file cannot be told "
        "apart, and a server that stopped writing is hidden by the others (give each server's files as they are)",
        "that the API server's audit backend dropped nothing: a batching or webhook backend that overflows drops "
        "events, counts them in the API server's metrics, and writes nothing about it in the log",
    ]
    thresholds = [f["silenceThresholdSeconds"] for f in files if f["silenceThresholdSeconds"] is not None]
    return _source(
        "audit-log",
        incomplete,
        proven,
        not_proven,
        never,
        events=log.dated,
        undated=log.undated,
        **{
            "from": runtime._shown(window[0]) if window else None,
            "to": runtime._shown(window[1]) if window else None,
        },
        # The smallest silence called a hole in any file; None when no file had a rhythm to look for one by.
        silenceThresholdSeconds=min(thresholds) if thresholds else None,
        files=files[:MAX_LISTED],
        filesWithheld=max(0, len(files) - MAX_LISTED),
        silences=[
            {"file": name, "from": runtime._shown(a), "to": runtime._shown(b), "seconds": round(b - a, 3)}
            for name, a, b, _ in holes[:MAX_LISTED]
        ],
        silencesWithheld=max(0, len(holes) - MAX_LISTED),
        uncovered=[
            {"from": runtime._shown(a), "to": runtime._shown(b), "seconds": round(b - a, 3)}
            for a, b in log.between[:MAX_LISTED]
        ],
        apart=[
            {"file": name, "how": how, "at": runtime._shown(mine), "others": runtime._shown(theirs)}
            for name, how, mine, theirs in log.lopsided[:MAX_LISTED]
        ],
        cutLines=log.cut,
    )


def _node(name: str) -> str:
    return name or "a node the record does not name"


#: What a reason falls back to when a sensor that has a check passed none and no line says which (rt37 L1).
NO_CANARY = "no canary was seen"


def _heartbeat_short(host: str, beat: Any, since: datetime | None, until: datetime | None = None) -> list[str]:
    """Why one host's metrics snapshots do not prove Falco dropped nothing since the input was collected; empty when
    they do. Proof is two or more different snapshots, at different times that can be read, over which `scap.n_evts`
    rose, with every drop counter present, no restart between them, the collection inside their span, and their
    span reaching ``until``, the end of the review (G546): what came after the last snapshot is in none."""
    short: list[str] = []
    if not host:
        # rt37 L4: two Falcos that name no host are one key here, and their snapshots one series.
        short.append(
            f"{beat.snapshots} metrics snapshot(s) name no host (hostname, evt.hostname): they cannot be placed on "
            "a node, and two hosts that name none cannot be told apart"
        )
    if beat.uncounted:
        short.append(
            f"{beat.uncounted} of its {beat.snapshots} metrics snapshot(s) carry no kernel drop counter "
            "(metrics.kernel_event_counters_enabled)"
        )
    if beat.unqueued:
        short.append(
            f"{beat.unqueued} of its {beat.snapshots} metrics snapshot(s) carry no output-queue drop "
            "counter (falco.outputs_queue_num_drops)"
        )
    if beat.restarts:
        short.append(
            f"its counters fell or its start time changed {beat.restarts} time(s) between snapshots: "
            "Falco restarted, and what it dropped before it did is in no snapshot"
        )
    if beat.undated:
        short.append(
            f"{beat.undated} of its metrics snapshot(s) carry no time that can be read (RFC 3339 with a zone), so "
            "they are in no order and at neither end of a span"
        )
    if beat.unkept:
        short.append(f"{beat.unkept} of its metrics snapshot(s) were past the {beat.snapshots:,} kept and not read")
    if beat.instants < 2:
        again = f" ({beat.duplicates} line(s) repeat a snapshot already read, and are one)" if beat.duplicates else ""
        short.append(
            f"{beat.instants} dated metrics snapshot(s){again} say what was counted at one moment, and two at "
            "different times are needed to say anything about the time between them"
        )
    elif beat.counted_from is None or beat.counted_to is None or beat.counted_to <= beat.counted_from:
        short.append(
            f"scap.n_evts does not rise from its first snapshot to its last ({beat.counted_from} to "
            f"{beat.counted_to}): nothing shows a Falco that was reading events between them"
        )
    if beat.instants >= 2 and beat.span is not None:
        if since is None:
            short.append(
                "no --collected-at says when the input was collected, so its snapshots are not shown to cover the "
                "time since"
            )
        elif not (beat.span[0] <= since.timestamp() - runtime.CLOCK_SLACK and since.timestamp() < beat.span[1]):
            # G560: the node's clock and the collector's may disagree by CLOCK_SLACK, so the first snapshot must come
            # that much before the collection to be before it.
            short.append(
                f"its snapshots run from {beat.first} to {beat.last} and the input was collected at "
                f"{runtime._shown(since.timestamp())}, outside them or within {runtime.CLOCK_SLACK:g} s of their "
                "start, which two clocks cannot order: what Falco dropped since then, or before its first snapshot, "
                "is in no snapshot given"
            )
        if until is not None and beat.span[1] < until.timestamp() + runtime.CLOCK_SLACK:
            short.append(
                f"its last snapshot is at {beat.last} and the review runs to {runtime._shown(until.timestamp())}, "
                f"when the audit log ends, and the node's clock and the API server's may disagree by "
                f"{runtime.CLOCK_SLACK:g} s: what Falco dropped after "
                f"{runtime._span(max(0.0, until.timestamp() - beat.span[1]))} before that is in no snapshot "
                "given (export the sensor output after the audit log, G546, G560)"
            )
    return short


def _covered(sightings: list[dict[str, Any]], until: datetime | None) -> tuple[set[str], dict[str, str]]:
    """(nodes a canary covers for the whole review, node -> the last canary time where it covers one moment only).
    A canary shows its sensor working when it ran and nothing after (G546): a node is covered when one was seen
    there at or after ``until``, the end of the review; without an end any canary counts, as before."""
    last: dict[str, tuple[float, str]] = {}
    for s in sightings:
        node, at = str(s.get("node")), str(s.get("at") or "")
        when = runtime._time(at)
        stamp = when.timestamp() if when is not None else float("-inf")
        if node not in last or stamp > last[node][0]:
            last[node] = (stamp, at)
    if until is None:
        return set(last), {}
    # G560: a canary on a node's clock is after the audit log's end only with CLOCK_SLACK to spare.
    covered = {n for n, (stamp, _) in last.items() if stamp >= until.timestamp() + runtime.CLOCK_SLACK}
    return covered, {n: at for n, (_, at) in last.items() if n not in covered}


def sensors(
    log: SensorLog,
    witness: dict[str, Any] | None,
    *,
    since: datetime | None = None,
    reviewed: frozenset[str] = frozenset(),
    until: datetime | None = None,
) -> list[dict[str, Any]]:
    """``until``: when the review ends, the audit log's last event (G546); None when no audit log says.

    One entry per sensor whose records the file holds: what it says it dropped, by node and with the count; a
    Falco heartbeat that counted no drop; a canary that was seen; and the nodes with neither. ``since``: when the
    input was collected. ``reviewed``: the nodes the input places a reviewed pod on -- each must be shown covered by
    every sensor given that has a check for it, whether or not the sensor's file names the node (rt37 M3)."""
    out: list[dict[str, Any]] = []
    seen_by: dict[str, list[dict[str, Any]]] = {}
    for s in (witness or {}).get("seen") or []:
        seen_by.setdefault(str(s.get("sensor")), []).append(s)
    for sensor in _SENSORS:
        nodes = set(log.seen.get(sensor, set()))
        losses = [x for x in log.losses if x.sensor == sensor]
        if not nodes and not losses:
            continue
        by_node: dict[str, list[Any]] = {}
        for x in losses:
            by_node.setdefault(x.node, []).append(x)
        incomplete: list[str] = []
        dropped: list[dict[str, Any]] = []
        for node in sorted(by_node):
            mine = by_node[node]
            counted = sum(x.count for x in mine if x.count is not None)
            uncounted = sum(1 for x in mine if x.count is None)
            times = sorted(x.at for x in mine if x.at)
            when = f", from {times[0]} to {times[-1]}" if times else ""
            kinds = ", ".join(sorted({x.what for x in mine})[:3])
            said = f"{counted:,} event(s)" + (
                f" and {uncounted} record(s) that give no number" if uncounted and counted else ""
            )
            if not counted:
                said = "events, a number it does not give"
            incomplete.append(
                f"{sensor} on {_node(node)} dropped {said}, in {len(mine)} record(s){when} ({kinds}): what it would "
                "have shown about every pod on that node is missing, not absent"
            )
            dropped.append(
                {
                    "node": node,
                    "records": len(mine),
                    "events": counted,
                    "recordsWithoutACount": uncounted,
                    "from": times[0] if times else "",
                    "to": times[-1] if times else "",
                }
            )
        proven: list[str] = []
        not_proven: list[str] = []
        # A canary is this sensor's own: Falco seeing one says nothing about Tetragon on that node (rt37 H2). It
        # covers the review only when one was seen at or after its end (G546).
        witnessed, moment = _covered(seen_by.get(sensor, []), until)
        end = runtime._shown(until.timestamp()) if until is not None else ""
        for node in sorted(moment)[:MAX_LISTED]:
            not_proven.append(
                f"that {sensor} on {_node(node)} kept watching after its canary at {moment[node]}: the review runs to "
                f"{end}, when the audit log ends, and "
                "a canary shows its sensor working at one moment; fire it again at the end of the window "
                "(`posture tripwires --canary`), then export the sensor output"
            )
        for s in sorted(seen_by.get(sensor, []), key=lambda s: (str(s.get("node")), str(s.get("at"))))[:MAX_LISTED]:
            proven.append(
                f"{sensor} saw the canary on node {s.get('node')} at {s.get('at')}: one process, on that node, at "
                "that time"
            )
        if sensor == "falco":
            for host in sorted(log.heartbeats):
                if host in by_node:
                    continue  # it dropped: said above
                short = _heartbeat_short(host, log.heartbeats[host], since, until)
                beat = log.heartbeats[host]
                if not short:
                    proven.append(
                        f"falco on {_node(host)} counted no dropped syscall event and no alert dropped from its "
                        f"output queue between {beat.first} and {beat.last} ({beat.snapshots} metrics snapshots, "
                        "no restart between them), from before the input was collected"
                    )
                elif host not in witnessed:
                    # With a canary seen there the node is witnessed, and a short heartbeat takes nothing from that.
                    not_proven.append(f"that falco on {_node(host)} dropped nothing: " + "; ".join(short))
        # Every node this sensor must be shown to cover: the ones its records name, and the ones a reviewed pod runs
        # on -- a Falco proven on n1 says nothing about the pod on n2 (rt37 M3).
        wanted = {*nodes, *reviewed} if FAILABLE_CHECKS[sensor] else set()
        told = {*by_node, *witnessed, *moment, *(log.heartbeats if sensor == "falco" else ())}
        quiet = sorted(n for n in wanted if n not in told)
        named = ", ".join(_node(n) for n in quiet[:5]) + (f" and {len(quiet) - 5} more" if len(quiet) > 5 else "")
        if sensor == "falco" and (quiet or not nodes):
            not_proven.append(
                f"that falco on {named or 'any node'} dropped nothing: the file holds no drop event, no metrics "
                "snapshot and no canary from there, and a file with no drop event is the same file whether none "
                "was dropped or Falco was not told to write one (syscall_event_drops.actions: alert, or "
                "metrics.enabled with metrics.output_rule; or run `posture tripwires --canary`)"
            )
        if sensor == "tetragon" and quiet:
            # rt37 H2: one canary seen anywhere read as "no gap found" for every node the file named.
            not_proven.append(
                f"that tetragon on {named} saw what ran there: {NO_CANARY} there, and a Tetragon file shows what "
                "it lost and never that it lost nothing"
            )
        out.append(
            _source(
                sensor,
                incomplete,
                proven,
                not_proven,
                [_SENSOR_BLIND[sensor]],
                nodes=sorted(n for n in nodes if n)[:MAX_LISTED],
                dropped=dropped[:MAX_LISTED],
                droppedEvents=sum(d["events"] for d in dropped),
                heartbeats=[
                    {
                        "node": host,
                        "snapshots": b.snapshots,
                        "from": b.first,
                        "to": b.last,
                        "withoutDropCounters": b.uncounted,
                        "withoutQueueCounter": b.unqueued,
                        "restarts": b.restarts,
                    }
                    for host, b in sorted(log.heartbeats.items())
                ][:MAX_LISTED]
                if sensor == "falco"
                else [],
                canaryNodes=sorted(witnessed)[:MAX_LISTED],
            )
        )
    return out


def cloud(log: CloudLog, reasons: list[str]) -> dict[str, Any]:
    return _source(
        "cloud-events",
        list(reasons),
        [],
        [],
        [
            "that the trail delivered every record: CloudTrail's digest files, which say which log files a period "
            "should hold, are not read, so a file that was never downloaded leaves nothing here to notice"
        ],
        records=log.records,
    )


def losses_by_node(log: SensorLog) -> dict[str, str]:
    """Node -> what a sensor says it dropped there, for the workloads that run on it (``assess``). Only records that
    name a node: one that names none leaves the whole report undetermined already."""
    found: dict[str, list[Any]] = {}
    for x in log.losses:
        if x.node:
            found.setdefault(x.node, []).append(x)
    out: dict[str, str] = {}
    for node, mine in found.items():
        counted = sum(x.count for x in mine if x.count is not None)
        sensors_named = ", ".join(sorted({x.sensor for x in mine}))
        said = f"{counted:,} event(s)" if counted else "events, a number it does not give"
        out[node] = (
            f"the sensor on node {node} ({sensors_named}) dropped {said} in {len(mine)} record(s): what this workload "
            "did there while it did is not in the file"
        )
    return out


def section(
    *,
    log: runtime.Log | None,
    sensed: SensorLog | None,
    witness: dict[str, Any] | None,
    cloud_log: CloudLog | None,
    cloud_reasons: list[str] | None,
    since: datetime | None = None,
    reviewed: frozenset[str] = frozenset(),
    tampered: dict[str, list[str]] | None = None,
) -> dict[str, Any] | None:
    """The report's ``evidenceCompleteness``; None when no runtime evidence was given (nothing to be complete).
    ``tampered``: source -> each change to what it runs from that the audit log holds (G544); the source is
    incomplete, whatever else it proved."""
    sources: list[dict[str, Any]] = []
    if log is not None:
        sources.append(audit(log))
    # G546: the review runs from the collection to the audit log's last event; a sensor proven for less is not
    # proven for the review.
    until = log.last if log is not None else None
    if sensed is not None:
        sources += sensors(sensed, witness, since=since, reviewed=reviewed, until=until)
    if cloud_log is not None:
        sources.append(cloud(cloud_log, cloud_reasons or []))
    if log is None and sensed is None and cloud_log is None:
        return None
    # G536: how many of the values upstream documents for the fields each source's reader branches on have a
    # decision, and which values met in the input had none (each also a reason under the source's own section).
    unjudged = {**(log.unjudged if log is not None else {}), **(sensed.unjudged if sensed is not None else {})}
    for src in sources:
        src["enumDecisions"] = enums.coverage(str(src["source"]), unjudged)
    for src in sources:
        changed = (tampered or {}).get(str(src["source"]), [])
        if changed:
            src["incomplete"] = [*changed, *src["incomplete"]][:MAX_LISTED]
            src["state"] = INCOMPLETE
    states = [s["state"] for s in sources]
    return {
        "state": next((x for x in (INCOMPLETE, UNPROVEN, UNPROVABLE) if x in states), NO_GAP if sources else UNPROVEN),
        "sources": sources,
        "window": {
            "from": runtime._shown(since.timestamp()) if since is not None else "",
            "to": runtime._shown(until.timestamp()) if until is not None else "",
            "how": "from when the input was collected to the audit log's last event; a sensor must be shown to "
            f"cover all of it (G546), with {runtime.CLOCK_SLACK:g} s to spare at each end, since the collector's, "
            "the API server's and each node's clocks may disagree (G560)"
            if until is not None
            else "no audit log was given, so nothing says when the review ends",
        },
        "note": NOTE,
    }


def rely(section: dict[str, Any] | None, workloads: list[dict[str, Any]]) -> list[str]:
    """Which sources the report's passed objectives read, written onto each source, and one reason per unproven
    source among them: each leaves the report undetermined (G531).

    An assertion is one objective of one workload that the report states as ``contained``. A source is relied on by
    the assertions on the objectives its reader can take away (:data:`READS`): had the source shown an event, that
    objective would not read ``contained``, so its silence is what the pass rests on. An objective that is already
    open, or that nothing reported, rests on no source. No reader here offers a second, independent source for one
    assertion, so one source's proven state never stands in for another's.
    """
    if section is None:
        return []
    passed: dict[str, int] = {}
    for w in workloads:
        for oid, state in w["objectives"].items():
            if state == "contained":
                passed[oid] = passed.get(oid, 0) + 1
    reasons: list[str] = []
    for src in section["sources"]:
        reads = READS.get(str(src["source"]), ())
        relied = [o for o in reads if o in passed]
        src["reads"] = list(reads)
        src["reliedOnFor"] = relied
        if src["state"] == INCOMPLETE:
            src["effect"] = "undetermined"
        elif src["state"] == UNPROVEN and relied:
            src["effect"] = "undetermined"
            # The first check it failed, never a line no file could have bettered (rt37 L1).
            failed = src["notProven"][: int(src.get("failedChecks") or 0)]
            where = ", ".join(_node(str(n)) for n in (src.get("nodes") or [])[:5])
            fallback = f"{NO_CANARY}{' on ' + where if where else ''}: run `posture tripwires --canary`"
            first = failed[0] if failed else (fallback if src["source"] in _SENSORS else "no check on it passed")
            most = max(passed[o] for o in relied)
            reasons.append(
                f"{src['source']} is unproven and {', '.join(relied)} read contained for {most:,} workload(s) on what "
                f"it did not show; not proven: {first}"
            )
        elif src["state"] == UNPROVABLE:
            src["effect"] = "caveat"
            src["caveat"] = NEGATIVE_ONLY
        elif src["state"] == UNPROVEN:
            src["effect"] = "caveat"
            src["caveat"] = "no objective this report passed reads this source, so it changes no verdict"
        else:
            src["effect"] = "none"
    if not section["sources"]:
        # Evidence was given and no source in it could be named: never "unproven" beside exit 0 with nothing said
        # about what (rt37 M2). The readers give their own reason for such a file too.
        reasons.append(
            "runtime evidence was given and no source could be named in it, so nothing about it was proven and "
            "nothing in it can hold a verdict up"
        )
    section["undetermined"] = reasons
    return reasons
