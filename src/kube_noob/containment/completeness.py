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

``state`` is ``incomplete`` when anything was lost, else ``unproven`` when something could not be shown, else
``no gap found``. It is never "complete": every source here has a way to lose events that it does not write down, and
each says which. ``unproven`` changes no verdict -- the verdict never rested on the file -- and it is never a pass.
"""

from __future__ import annotations

from typing import Any

from kube_noob.containment import runtime
from kube_noob.containment.cloud import CloudLog
from kube_noob.containment.sensors import SensorLog

MAX_LISTED = 50
NOTE = (
    "no source is ever reported complete: 'no gap found' means each check under proven passed, and nothing wider; "
    "what is under notProven changes no verdict and is not a pass"
)
INCOMPLETE, UNPROVEN, NO_GAP = "incomplete", "unproven", "no gap found"
#: The sensors whose own records of loss are read, and what each can never show in its exported file.
_SENSOR_BLIND = {
    "falco": "",
    "tetragon": "what the kernel ring buffer lost: Tetragon counts it in its Prometheus metrics "
    "(tetragon_observer_ringbuf_events_lost_total, tetragon_bpf_missed_events_total) and writes no record of it "
    "in the exported JSON, so a Tetragon file can show a loss and never that there was none",
    "hubble": "that no flow was lost: Hubble writes a lost_events record when its own queue overflows, and none "
    "for a flow the datapath never handed it",
}


def _state(incomplete: list[str], not_proven: list[str]) -> str:
    return INCOMPLETE if incomplete else UNPROVEN if not_proven else NO_GAP


def _source(name: str, incomplete: list[str], proven: list[str], not_proven: list[str], **more: Any) -> dict[str, Any]:
    return {
        "source": name,
        "state": _state(incomplete, not_proven),
        "proven": proven[:MAX_LISTED],
        "notProven": not_proven[:MAX_LISTED],
        "incomplete": incomplete[:MAX_LISTED],
        "withheld": sum(max(0, len(x) - MAX_LISTED) for x in (incomplete, proven, not_proven)),
        **more,
    }


def audit(log: runtime.Log) -> dict[str, Any]:
    """The API audit log: its window, its holes, its cut lines, and what its policy leaves unwritten."""
    incomplete = list(log.reasons)
    proven: list[str] = []
    not_proven: list[str] = []
    window, rhythm, holes = log.window, log.rhythm, log.holes
    events = len(log.times)
    if window is not None and rhythm is not None and not holes:
        proven.append(
            f"no silence longer than {max(float(runtime.GAP_SECONDS), runtime.GAP_FACTOR * rhythm):.0f} s among "
            f"{events:,} event(s) from {runtime._shown(window[0])} to {runtime._shown(window[1])}"
            + (", counted from when the input was collected" if log.since is not None else "")
        )
    elif rhythm is None and events:
        not_proven.append(
            f"that the log has no hole: {events:,} dated event(s) are too few to tell a silence from a quiet cluster "
            f"(a rhythm is read from {runtime.GAP_MIN_EVENTS} or more)"
        )
    if log.total and not log.unread:
        proven.append("every line was read as an audit event, and none stops in the middle of one")
    if log.since is None:
        not_proven.append(
            "that the log covers the time since the manifests were collected: no --collected-at says when that was"
        )
    elif log.first is not None and log.last is not None and log.first <= log.since <= log.last:
        proven.append("the log begins before the input was collected and ends after it")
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
    not_proven.append(
        "that the API server's audit backend dropped nothing: a batching or webhook backend that overflows drops "
        "events, counts them in the API server's metrics, and writes nothing about it in the log"
    )

    def shown(seconds: float | None) -> str | None:
        return runtime._shown(seconds) if seconds is not None else None

    return _source(
        "audit-log",
        incomplete,
        proven,
        not_proven,
        events=events,
        **{"from": shown(window[0] if window else None), "to": shown(window[1] if window else None)},
        medianIntervalSeconds=round(rhythm, 6) if rhythm is not None else None,
        silenceThresholdSeconds=runtime.GAP_SECONDS,
        silences=[
            {"from": runtime._shown(a), "to": runtime._shown(b), "seconds": round(b - a, 3)}
            for a, b in holes[:MAX_LISTED]
        ],
        silencesWithheld=max(0, len(holes) - MAX_LISTED),
        cutLines=log.cut,
    )


def _node(name: str) -> str:
    return name or "a node the record does not name"


def sensors(log: SensorLog, witness: dict[str, Any] | None) -> list[dict[str, Any]]:
    """One entry per sensor whose records the file holds: what it says it dropped, by node and with the count; a
    Falco heartbeat that counted no drop; a canary that was seen; and the nodes with neither."""
    out: list[dict[str, Any]] = []
    seen_by: dict[str, list[dict[str, Any]]] = {}
    for s in (witness or {}).get("seen") or []:
        seen_by.setdefault(str(s.get("sensor")), []).append(s)
    for sensor in ("falco", "tetragon", "hubble"):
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
        witnessed = {str(s.get("node")) for s in seen_by.get(sensor, [])}
        for s in sorted(seen_by.get(sensor, []), key=lambda s: (str(s.get("node")), str(s.get("at"))))[:MAX_LISTED]:
            proven.append(
                f"{sensor} saw the canary on node {s.get('node')} at {s.get('at')}: one process, on that node, at "
                "that time"
            )
        beating: set[str] = set()
        if sensor == "falco":
            for host in sorted(log.heartbeats):
                beat = log.heartbeats[host]
                if host in by_node:
                    continue  # it dropped: said above
                span = f" from {beat.first} to {beat.last}" if beat.first and beat.last else ""
                if beat.uncounted:
                    not_proven.append(
                        f"that falco on {_node(host)} dropped nothing: {beat.uncounted} of its {beat.snapshots} "
                        "metrics snapshot(s) carry no kernel drop counter (metrics.kernel_event_counters_enabled)"
                    )
                else:
                    beating.add(host)
                    proven.append(
                        f"falco on {_node(host)} wrote {beat.snapshots} metrics snapshot(s){span}, each counting no "
                        "dropped syscall event and no alert dropped from its output queue"
                    )
        quiet = sorted(n for n in nodes if n not in by_node and n not in beating and n not in witnessed)
        if sensor == "falco" and (quiet or not nodes):
            named = ", ".join(_node(n) for n in quiet[:5]) + (f" and {len(quiet) - 5} more" if len(quiet) > 5 else "")
            not_proven.append(
                f"that falco on {named or 'any node'} dropped nothing: the file holds no drop event, no metrics "
                "snapshot and no canary from there, and a file with no drop event is the same file whether none "
                "was dropped or Falco was not told to write one (syscall_event_drops.actions: alert, or "
                "metrics.enabled with metrics.output_rule; or run `posture tripwires --canary`)"
            )
        if _SENSOR_BLIND[sensor]:
            not_proven.append(_SENSOR_BLIND[sensor])
        out.append(
            _source(
                sensor,
                incomplete,
                proven,
                not_proven,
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
) -> dict[str, Any] | None:
    """The report's ``evidenceCompleteness``; None when no runtime evidence was given (nothing to be complete)."""
    sources: list[dict[str, Any]] = []
    if log is not None:
        sources.append(audit(log))
    if sensed is not None:
        sources += sensors(sensed, witness)
    if cloud_log is not None:
        sources.append(cloud(cloud_log, cloud_reasons or []))
    if log is None and sensed is None and cloud_log is None:
        return None
    states = [s["state"] for s in sources]
    return {
        "state": INCOMPLETE if INCOMPLETE in states else UNPROVEN if UNPROVEN in states or not sources else NO_GAP,
        "sources": sources,
        "note": NOTE,
    }
