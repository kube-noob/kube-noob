"""What changed since the last review (G523): `posture contain --since PREVIOUS`.

Between two reviews a team asks one question of a containment report: what got worse? `--since PREVIOUS` compares
this run with a JSON report an earlier `posture contain --format json` wrote, or with the verdicts a G517 receipt or
a G521 attestation binds, and adds a ``since`` section:

- per workload, the previous verdict, the current one and the change (``worse``, ``better``, ``same``, ``new``,
  ``gone``), with each objective's change;
- ``pathsReappeared``: a proven path now whose (objective, from, relation, to) the previous report did not list for
  that workload;
- ``pathsNotCompared``: a proven path now that the previous file cannot show was absent -- a receipt or attestation
  records verdicts, not paths, and a report that withheld a workload's reasons does not list all of its paths;
- ``pathsClosed``: listed before, not proven now, on an objective this run DECIDED with nothing left unread. Never
  proof. ``pathsUnknown`` holds the rest: a path absent now because its objective is undetermined, its edge was not
  followed, or the report could not read everything it was given is not closed;
- ``newNotContained``: a workload the previous file did not have whose verdict is not contained. An exported Pod
  whose owner (G516's ownerReferences rule) was in the previous file is counted under its owner, unless the Pod reads
  worse than its owner, so a rollout does not read as a new workload and a worse Pod is never hidden;
- ``comparable``: false, with the reasons, when the previous file names another kube-noob release, or none, other
  accepted assumptions, another profile, another CNI, or other evidence streams. The comparison is still made.

A verdict that got better is listed and proves nothing, as in G517. The exit code is always the assessment's: a
comparison neither raises it (anything that got worse already makes the assessment exit 1 or 5) nor lowers it (a
ratchet that passed a not-contained bundle because it was not-contained last time too is a pass on a bad verdict).
What got worse is ``summary``: integer counts and ``regressed``, which a CI reads from the JSON.

Workloads are compared by Kind/namespace/name, as the report keys them: a workload renamed is ``gone`` and ``new``.
The previous file is a reporting baseline, not a bound one: nothing but its own shape is checked, so a gate holds a
run to a receipt with ``--verify-receipt``, not to a report with ``--since``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob import __version__
from kube_noob.containment.model import RELATIONS, STATES
from kube_noob.errors import ConfigError, KubeNoobError

#: The largest previous file read: a report of thousands of workloads is tens of megabytes; anything larger is
#: refused before it is read, never cut.
MAX_BYTES = 64_000_000
#: How many entries each list carries before it says how many more there are.
LISTED = 50
#: The changes a workload, an objective or the bundle can show, in the order the text names them.
CHANGES = ("worse", "better", "same", "new", "gone")
#: Worst first, as `model.STATES`; "not evaluated" weighs as undetermined, which is what it decides.
RANK = {"not-contained": 0, "contradicted": 1, "undetermined": 2, "not evaluated": 2, "contained": 3}
DECIDED = ("contained", "not-contained")
_PATH_OUT = "path out: "
#: The evidence streams a report shows it was given, by its section.
_STREAMS = (("runtime", "audit-log"), ("sensors", "sensor-events"), ("cloud", "cloud-events"))
BETTER_IS_NOT_PROOF = (
    "a verdict that is better than the previous one is listed and proves nothing: evidence can only take a verdict "
    "away, so a better reading needs a review of its own"
)
CLOSED_IS_NOT_PROOF = (
    "a path closed since the previous review is one this run decided is not proven, with nothing it was given left "
    "unread; it is listed and proves nothing"
)
NOT_BOUND = (
    "the previous file is a reporting baseline: nothing but its shape is checked. Hold a deployment to a review with "
    "--verify-receipt"
)
RENAMED = "a workload is compared by Kind/namespace/name: one renamed is gone and new"
VERDICTS_ONLY = "a receipt or attestation records verdicts, not paths"


class SinceError(KubeNoobError):
    """The previous file is not one `--since` reads. Refused input: exit 4."""


def _refuse(where: str, why: str) -> SinceError:
    return SinceError(f"--since {where}: {why}")


@dataclass
class Previous:
    """What a previous review recorded, whatever file it came from."""

    file: str
    kind: str
    sha256: str
    verdict: str
    workloads: dict[str, str]
    objectives: dict[str, dict[str, str]]
    #: workload -> {(objective, path)} of its proven paths; None when the file records no path at all.
    paths: dict[str, set[tuple[str, str]]] | None
    #: workload -> how many reasons the report withheld, when its listed paths may not be all of them.
    incomplete: dict[str, int] = field(default_factory=dict)
    profile: dict[str, Any] = field(default_factory=dict)
    release: str | None = None
    streams: set[str] | None = None
    #: (source, why, n) of every reason the previous report was undetermined that no workload carries; None when the
    #: file does not record them (a receipt).
    gaps: set[tuple[str, str, int]] | None = None


# --- reading -------------------------------------------------------------------------------------------------------


def _json(raw: bytes, where: str) -> Any:
    from kube_noob import sanitize

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _refuse(where, f"not UTF-8 text ({exc.reason} at byte {exc.start})") from exc
    try:
        # A key given twice is refused: json.loads keeps the last copy, and a reader of the first would read another
        # verdict than the one compared (as G521 refuses it).
        return sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE, object_pairs_hook=sanitize.unique_keys)
    except sanitize.JsonTooDeep as exc:
        raise _refuse(where, str(exc)) from exc
    except ValueError as exc:
        raise _refuse(where, f"not JSON, or not all of it ({exc})") from exc


def load(path: Path) -> Previous:
    """Read the previous file, bounded, and refuse anything that is not a containment report, receipt or attestation
    this kube-noob reads (exit 4); a file that is not there is exit 2."""
    where = str(path)
    if path.is_dir():
        raise ConfigError(f"--since names a file, and {where} is a directory")
    try:
        with path.open("rb") as fh:
            # One byte past the limit, never the whole file: a file over it is refused, not cut and not loaded.
            raw = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"--since {where}: {exc.strerror or exc}") from exc
    if len(raw) > MAX_BYTES:
        raise _refuse(where, f"it is more than the {MAX_BYTES} bytes a previous report is read up to")
    doc = _json(raw, where)
    digest = hashlib.sha256(raw).hexdigest()
    if not isinstance(doc, dict):
        raise _refuse(where, f"the document is a JSON {type(doc).__name__}, not an object")
    from kube_noob import receipt as rc
    from kube_noob.containment import assess

    schema = doc.get("schema")
    if schema == assess.SCHEMA:
        return _from_report(doc, where, digest)
    if schema == rc.SCHEMA:
        return _from_receipt(rc.parse(doc, where), where, digest, "receipt")
    if "_type" in doc or "payloadType" in doc or "mediaType" in doc:
        from kube_noob.containment import attestation

        found, _came = attestation.read(doc, where)
        return _from_receipt(attestation.accept(found), where, digest, "attestation")
    if isinstance(schema, str) and schema.startswith("kube-noob/containment "):
        raise _refuse(where, f"schema {schema!r} is not {assess.SCHEMA!r}, the containment report this kube-noob reads")
    raise _refuse(
        where,
        f"not a `posture contain --format json` report ({assess.SCHEMA}), a containment receipt or an attestation "
        f"(it holds {sorted(str(k) for k in doc)[:8]})",
    )


def _label(e: dict[str, Any]) -> str:
    return f"{e.get('from')} {e.get('relation')} {e.get('to')}"


def _paths_of(w: dict[str, Any], where: str) -> tuple[set[tuple[str, str]], int]:
    """(the workload's proven paths as (objective, path), how many reasons were withheld so the set may be short).

    From its edges when the report kept them, else every reason, else the reasons it lists: a proven path is the
    reason ``RC-n: path out: <from> <relation> <to>`` `model.decide` writes for every objective naming it."""
    edges = w.get("edges")
    if edges is not None:
        if not isinstance(edges, list):
            raise _refuse(where, f"the edges of {w.get('workload')!r} are not a list")
        out: set[tuple[str, str]] = set()
        for e in edges:
            if not isinstance(e, dict) or not isinstance(e.get("objective"), str):
                raise _refuse(where, f"an edge of {w.get('workload')!r} is not an edge with an objective")
            if e.get("state") == "holds":
                out.add((e["objective"], _label(e)))
        return out, 0
    every = w.get("everyReason")
    reasons = every if every is not None else w.get("reasons", [])
    withheld = 0 if every is not None else w.get("reasonsWithheld", 0)
    if not isinstance(reasons, list) or [r for r in reasons if not isinstance(r, str)]:
        raise _refuse(where, f"the reasons of {w.get('workload')!r} are not a list of sentences")
    if not isinstance(withheld, int) or isinstance(withheld, bool) or withheld < 0:
        raise _refuse(where, f"reasonsWithheld of {w.get('workload')!r} is not a count")
    found: set[tuple[str, str]] = set()
    for r in reasons:
        oid, sep, rest = r.partition(": ")
        if sep and rest.startswith(_PATH_OUT):
            found.add((oid, rest.removeprefix(_PATH_OUT)))
    return found, withheld


def _state(value: Any, where: str, what: str, allowed: tuple[str, ...] | dict[str, int] = STATES) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise _refuse(where, f"{what} is {value!r}, not a state this kube-noob reads")
    return value


def _objectives(value: Any, where: str, ref: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise _refuse(where, f"the objectives of {ref!r} are not a mapping")
    return {str(k): _state(v, where, f"objective {k} of {ref!r}", RANK) for k, v in value.items()}


def _from_report(doc: dict[str, Any], where: str, digest: str) -> Previous:
    from kube_noob.containment import export

    verdict = _state(doc.get("verdict"), where, "the report's verdict")
    raw = doc.get("workloads")
    if not isinstance(raw, list):
        raise _refuse(where, "the report has no workloads list")
    workloads: dict[str, str] = {}
    objectives: dict[str, dict[str, str]] = {}
    paths: dict[str, set[tuple[str, str]]] = {}
    incomplete: dict[str, int] = {}
    for w in raw:
        if not isinstance(w, dict) or not isinstance(w.get("workload"), str) or not w["workload"]:
            raise _refuse(where, "a workload entry has no Kind/namespace/name")
        ref = w["workload"]
        if ref in workloads:
            raise _refuse(where, f"the workload {ref!r} is listed twice")
        workloads[ref] = _state(w.get("verdict"), where, f"the verdict of {ref!r}")
        objectives[ref] = _objectives(w.get("objectives"), where, ref)
        paths[ref], withheld = _paths_of(w, where)
        if withheld:
            incomplete[ref] = withheld
    # A report whose verdict is better than one of its own workloads was not written by kube-noob: the bundle takes
    # its worst workload.
    worst = min((RANK[v] for v in workloads.values()), default=RANK["undetermined"])
    if RANK[verdict] > worst:
        raise _refuse(where, f"its verdict is {verdict} and a workload in it reads worse: the report is not consistent")
    prof = doc.get("profile")
    if not isinstance(prof, dict) or not isinstance(prof.get("accepted"), list):
        raise _refuse(where, "the report's profile section has no accepted assumptions list")
    tool = doc.get("tool")
    release = tool.get("version") if isinstance(tool, dict) and isinstance(tool.get("version"), str) else None
    return Previous(
        file=where,
        kind="report",
        sha256=digest,
        verdict=verdict,
        workloads=workloads,
        objectives=objectives,
        paths=paths,
        incomplete=incomplete,
        profile=prof,
        release=release,
        streams={name for key, name in _STREAMS if doc.get(key) is not None},
        gaps={(g["source"], g["why"], int(g["n"])) for g in export.gaps(doc) if g["source"] != "workload"},
    )


def _from_receipt(doc: dict[str, Any], where: str, digest: str, kind: str) -> Previous:
    """The verdicts a receipt binds (the reviewed ones: the --fix output's when it has one), after G517's checks."""
    from kube_noob.containment import receipt as contain_receipt

    contain_receipt.accept(doc)
    payload = doc["payload"]
    scope, recorded = payload["scope"], payload["verdict"]
    fixed = scope.get("fixed") is not None
    section = recorded.get("fixed") if fixed else recorded.get("input")
    state, workloads = contain_receipt._states(section, "verdict.fixed" if fixed else "verdict.input")
    objectives = {
        str(w["workload"]): _objectives(w.get("objectives"), where, str(w["workload"])) for w in section["workloads"]
    }
    roles = {str(i.get("role", "")) for i in payload.get("inputs") or [] if isinstance(i, dict)}
    tool = payload.get("tool")
    release = tool.get("version") if isinstance(tool, dict) and isinstance(tool.get("version"), str) else None
    prof = scope.get("profile")
    return Previous(
        file=where,
        kind=kind,
        sha256=digest,
        verdict=state,
        workloads=workloads,
        objectives=objectives,
        paths=None,
        profile=prof if isinstance(prof, dict) else {},
        release=release,
        streams={name for _, name in _STREAMS if f"evidence:{name}" in roles},
        gaps=None,
    )


# --- comparing -----------------------------------------------------------------------------------------------------


def owners(text: str) -> dict[str, list[str]]:
    """Pod workload -> the workloads in the input that own it, by G516's rule (`runtime._Workloads._controllers`)."""
    from kube_noob import attack_paths as ap
    from kube_noob.containment import network, runtime
    from kube_noob.yamlio import load_documents

    data = [d.data for d in load_documents(text) if isinstance(d.data, dict)]
    sites = ap._sites(ap.Inventory.from_documents(data), owned=True)
    named = list(zip(network._refs(sites), sites, strict=True))
    found = runtime._Workloads(named)
    out: dict[str, list[str]] = {}
    for ref, site in named:
        if site.obj.get("kind") == "Pod":
            mine = [o for o in found._controllers(ap._ns(site.obj), ap._name(site.obj)) if o != ref]
            if mine:
                out[ref] = mine
    return out


def change(was: str | None, now: str | None) -> str:
    if was is None:
        return "new"
    if now is None:
        return "gone"
    if RANK[now] < RANK[was]:
        return "worse"
    return "better" if RANK[now] > RANK[was] else "same"


def profile_digest(prof: dict[str, Any]) -> str:
    """A digest of what the verdict rests on in a profile: the assumptions it accepts, the boundary it declares, its
    CNI and what was set aside. A report and a receipt both state these; neither carries the other's bytes."""
    from kube_noob import receipt as rc

    return rc.digest_of(
        {
            "accepted": sorted(str(a) for a in prof.get("accepted") or []),
            "boundary": sorted(str(b) for b in prof.get("boundary") or []),
            "cni": prof.get("cni"),
            "withheld": prof.get("withheld") or [],
        }
    )


def _split(path: str) -> dict[str, str]:
    parts = path.split(" ", 2)
    if len(parts) == 3 and parts[1] in RELATIONS:
        return {"from": parts[0], "relation": parts[1], "to": parts[2]}
    return {}


def _capped(name: str, values: list[Any], out: dict[str, Any]) -> None:
    out[name] = values[:LISTED]
    out[f"{name}Withheld"] = max(0, len(values) - LISTED)


def _comparability(prev: Previous, report: dict[str, Any], streams: set[str]) -> list[str]:
    now_prof: dict[str, Any] = report["profile"]
    why: list[str] = []
    if prev.release is None:
        why.append(
            "the previous file does not say which kube-noob release wrote it: a change may be the readers', not the "
            "cluster's"
        )
    elif prev.release != __version__:
        why.append(
            f"the previous file was written by kube-noob {prev.release} and this is {__version__}: a change may be the "
            "readers', not the cluster's"
        )
    then = {str(a) for a in prev.profile.get("accepted") or []}
    now = {str(a) for a in now_prof.get("accepted") or []}
    accepted_moved = then != now
    if accepted_moved:
        said = [f"accepted now and not then: {', '.join(sorted(now - then))}" if now - then else ""]
        said.append(f"accepted then and not now: {', '.join(sorted(then - now))}" if then - now else "")
        why.append("the profile accepts other assumptions (" + "; ".join(s for s in said if s) + ")")
    cni_moved = prev.profile.get("cni") != now_prof.get("cni")
    if cni_moved:
        why.append(f"the profile names CNI {now_prof.get('cni')!r}, the previous one {prev.profile.get('cni')!r}")
    if profile_digest(prev.profile) != profile_digest(now_prof) and not (accepted_moved or cni_moved):
        why.append("the profile declares another boundary or sets other assumptions aside")
    if prev.streams is not None and prev.streams != streams:
        gone, added = sorted(prev.streams - streams), sorted(streams - prev.streams)
        if gone:
            why.append(
                f"evidence read then and not now: {', '.join(gone)} (a verdict may read better for less evidence)"
            )
        if added:
            why.append(f"evidence read now and not then: {', '.join(added)}")
    return why


def _now_paths(
    w: dict[str, Any], closes: frozenset[str] = frozenset()
) -> tuple[set[tuple[str, str]], dict[tuple[str, str], set[str]], dict[str, dict[str, str]]]:
    """(the proven paths, every reading of each path by state, and path -> its from/relation/to) of a workload in
    this run's report, which the command assesses with its edges kept (`keep_edges`). An absent reading that rests on
    an assumption ``closes`` does not hold is undetermined, as `model.decide` reads it."""
    held: set[tuple[str, str]] = set()
    states: dict[tuple[str, str], set[str]] = {}
    parts: dict[str, dict[str, str]] = {}
    for e in w.get("edges") or []:
        key = (str(e.get("objective")), _label(e))
        read = str(e.get("state"))
        if read == "absent" and {str(x) for x in e.get("assumptions") or []} - closes:
            read = "undetermined"
        states.setdefault(key, set()).add(read)
        parts[key[1]] = {"from": str(e.get("from")), "relation": str(e.get("relation")), "to": str(e.get("to"))}
        if e.get("state") == "holds":
            held.add(key)
    if not isinstance(w.get("edges"), list):
        # The capped reasons would hide a path past the 50th: this run's report is compared with its edges kept.
        raise ValueError(f"this run's report of {w.get('workload')!r} carries no edges to compare")
    return held, states, parts


def compare(
    prev: Previous,
    report: dict[str, Any],
    *,
    owned_by: dict[str, list[str]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(the report's ``since`` section, the baseline the SARIF export reads: ``guid``, ``rows`` -- (workload,
    objective) -> the result's baselineState, empty when the previous file cannot show it, and its ``since`` record --
    and ``gaps``, the previous report's own undetermined reasons, or None when the file records none). ``report`` is
    this run's, with each workload's edges; ``owned_by``: `owners` of this run's input."""
    from kube_noob.containment import export
    from kube_noob.containment.peers import BOUNDARY

    owned_by = owned_by or {}
    prof: dict[str, Any] = report["profile"]
    closes = frozenset(str(a) for a in prof.get("accepted") or []) | {
        f"{BOUNDARY}{b}" for b in prof.get("boundary") or []
    }
    now = {str(w["workload"]): w for w in report["workloads"]}
    now_verdicts = {ref: str(w["verdict"]) for ref, w in now.items()}
    streams = {name for key, name in _STREAMS if report.get(key) is not None}
    gaps_now = [g for g in export.gaps(report) if g["source"] != "workload"]
    left_unread = (
        f"this run could not read everything it was given ({gaps_now[0]['source']}: {gaps_now[0]['why']})"
        if gaps_now
        else ""
    )

    entries: list[dict[str, Any]] = []
    counts = dict.fromkeys(CHANGES, 0)
    worse: list[dict[str, Any]] = []
    better: list[dict[str, Any]] = []
    objectives_worse: list[dict[str, Any]] = []
    new_not_contained: list[dict[str, Any]] = []
    reappeared: list[dict[str, Any]] = []
    not_compared: list[dict[str, Any]] = []
    closed: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    rows: dict[tuple[str, str], dict[str, Any]] = {}

    for ref in sorted(set(prev.workloads) | set(now)):
        was, is_now = prev.workloads.get(ref), now_verdicts.get(ref)
        moved = change(was, is_now)
        counts[moved] += 1
        then_obj = prev.objectives.get(ref, {})
        now_obj: dict[str, str] = dict(now[ref]["objectives"]) if ref in now else {}
        obj_changes: dict[str, dict[str, Any]] = {}
        for oid in sorted(set(then_obj) | set(now_obj)) if was is not None and is_now is not None else []:
            a, b = then_obj.get(oid), now_obj.get(oid)
            c = change(a, b)
            if c != "same":
                obj_changes[oid] = {"was": a, "now": b, "change": c}
            # An objective that appears and is not contained is worse: RC-8 is written only when found (G518).
            if c == "worse" or (c == "new" and b != "contained"):
                objectives_worse.append({"workload": ref, "objective": oid, "was": a, "now": b})
        entry: dict[str, Any] = {"workload": ref, "was": was, "now": is_now, "change": moved}
        if obj_changes:
            entry["objectives"] = obj_changes
        owners_here = [o for o in owned_by.get(ref, []) if o in now]
        if owners_here:
            entry["owner"] = owners_here[0]
        if moved == "worse":
            worse.append({"workload": ref, "was": was, "now": is_now})
        elif moved == "better":
            better.append({"workload": ref, "was": was, "now": is_now})
        if moved == "new" and is_now != "contained":
            # A Pod of a workload the previous review had is a rollout, counted under its owner -- unless the Pod
            # reads worse than its owner, which is then new and is never hidden behind it (G516's rule).
            under = [o for o in owners_here if o in prev.workloads and RANK[now_verdicts[o]] <= RANK[str(is_now)]]
            if under:
                entry["countedUnder"] = under[0]
            else:
                held, _, _ = _now_paths(now[ref])
                labels = sorted(f"{o}: {p}" for o, p in held)
                new_not_contained.append(
                    {
                        "workload": ref,
                        "verdict": is_now,
                        "paths": labels[:10],
                        "pathsWithheld": max(0, len(labels) - 10),
                    }
                )
        if moved != "same" or obj_changes:
            entries.append(entry)
        if was is None or is_now is None:
            continue

        held, readings, parts = _now_paths(now[ref], closes)
        listed = prev.paths.get(ref, set()) if prev.paths is not None else None
        row_new: dict[str, list[str]] = {}
        row_unsure: dict[str, int] = {}
        row_gone: dict[str, int] = {}
        for oid, path in sorted(held):
            shown = {"workload": ref, "objective": oid, **(parts.get(path) or _split(path)), "path": path}
            if listed is not None and (oid, path) in listed:
                continue
            if then_obj.get(oid) == "contained":
                # A path that holds makes every objective naming it not contained: one contained before had none.
                reappeared.append({**shown, "previousObjective": "contained"})
                row_new.setdefault(oid, []).append(path)
            elif listed is None:
                not_compared.append({**shown, "why": VERDICTS_ONLY})
                row_unsure[oid] = row_unsure.get(oid, 0) + 1
            elif ref in prev.incomplete:
                why = (
                    f"the previous report withheld {prev.incomplete[ref]} reason(s) of this workload, so it does not "
                    "show the path was absent"
                )
                not_compared.append({**shown, "why": why})
                row_unsure[oid] = row_unsure.get(oid, 0) + 1
            else:
                reappeared.append({**shown, "previousObjective": then_obj.get(oid)})
                row_new.setdefault(oid, []).append(path)
        for oid, path in sorted((listed or set()) - held):
            shown = {"workload": ref, "objective": oid, **_split(path), "path": path}
            state = now_obj.get(oid)
            why = ""
            if left_unread:
                why = left_unread
            elif state not in DECIDED:
                why = f"its objective is {state or 'not reported'} now"
            elif readings.get((oid, path), set()) - {"absent"}:
                why = "the path was read now and not decided"
            if why:
                unknown.append({**shown, "why": why})
            else:
                closed.append(shown)
            row_gone[oid] = row_gone.get(oid, 0) + 1
        for oid, b in now_obj.items():
            if b == "contained":
                continue
            a = then_obj.get(oid)
            said: dict[str, Any] = {
                "workload": moved,
                "objectiveWas": a,
                "objectiveNow": b,
                "objectiveChange": change(a, b),
            }
            if row_new.get(oid):
                said["pathsReappeared"] = row_new[oid][:LISTED]
            if row_unsure.get(oid):
                said["pathsNotCompared"] = row_unsure[oid]
            if a is None or a == "contained":
                state = "new"
            elif row_unsure.get(oid):
                state = ""  # the previous file cannot show what this result was: no baselineState is claimed
                said["baseline"] = "not compared: " + (
                    VERDICTS_ONLY if listed is None else "the previous report withheld reasons"
                )
            elif a == b and not row_new.get(oid) and not row_gone.get(oid):
                state = "unchanged"
            else:
                state = "updated"
            rows[(ref, oid)] = {"baselineState": state, "since": said}
    for ref, w in now.items():
        if ref in prev.workloads:
            continue
        for oid, b in (w.get("objectives") or {}).items():
            if b != "contained":
                rows[(ref, oid)] = {
                    "baselineState": "new",
                    "since": {"workload": "new", "objectiveWas": None, "objectiveNow": b, "objectiveChange": "new"},
                }

    bundle = {
        "was": prev.verdict,
        "now": str(report["verdict"]),
        "change": change(prev.verdict, str(report["verdict"])),
    }
    notes: list[str] = []
    if better or bundle["change"] == "better":
        notes.append(BETTER_IS_NOT_PROOF)
    if closed:
        notes.append(CLOSED_IS_NOT_PROOF)
    if prev.verdict in {"undetermined", "contradicted"}:
        notes.append(
            f"the previous review was itself {prev.verdict}: what it did not read is not an absence, so a path it "
            "did not list may have been there"
        )
    if counts["new"] and counts["gone"]:
        notes.append(RENAMED)
    notes.append(NOT_BOUND)
    incomparable = _comparability(prev, report, streams)
    section: dict[str, Any] = {
        "previous": {
            "file": prev.file,
            "kind": prev.kind,
            "sha256": prev.sha256,
            "verdict": prev.verdict,
            "release": prev.release,
            "workloads": len(prev.workloads),
            "pathsRecorded": prev.paths is not None,
        },
        "comparable": len(incomparable) == 0,
        "notComparable": incomparable,
        "profileDigest": {"previous": profile_digest(prev.profile), "now": profile_digest(report["profile"])},
        "bundle": bundle,
        "counts": counts,
        "summary": summary(
            worse=len(worse),
            objectives_worse=len(objectives_worse),
            bundle_worse=bundle["change"] == "worse",
            reappeared=len(reappeared),
            new_not_contained=len(new_not_contained),
            not_compared=len(not_compared),
            better=len(better),
            closed=len(closed),
            unknown=len(unknown),
        ),
    }
    for name, values in (
        ("workloads", entries),
        ("worse", worse),
        ("objectivesWorse", objectives_worse),
        ("newNotContained", new_not_contained),
        ("pathsReappeared", reappeared),
        ("pathsNotCompared", not_compared),
        ("pathsClosed", closed),
        ("pathsUnknown", unknown),
        ("better", better),
    ):
        _capped(name, values, section)
    section["betterIsNotProof"] = BETTER_IS_NOT_PROOF
    section["closedIsNotProof"] = CLOSED_IS_NOT_PROOF
    section["notes"] = notes
    return section, {"guid": baseline_guid(prev.sha256), "rows": rows, "gaps": prev.gaps}


def summary(
    *,
    worse: int,
    objectives_worse: int,
    bundle_worse: bool,
    reappeared: int,
    new_not_contained: int,
    not_compared: int,
    better: int,
    closed: int,
    unknown: int,
) -> dict[str, Any]:
    """The comparison as counts, and ``regressed``: true when a workload, an objective or the bundle reads worse, a
    path reappeared, a proven path cannot be shown to have been absent, or a new workload is not contained. Better,
    closed and unknown never make it false: they are counted beside it and decide nothing."""
    against = worse + objectives_worse + int(bundle_worse) + reappeared + new_not_contained + not_compared
    return {
        "regressed": against > 0,
        "worse": worse,
        "objectivesWorse": objectives_worse,
        "bundleWorse": bundle_worse,
        "reappeared": reappeared,
        "newNotContained": new_not_contained,
        "notCompared": not_compared,
        "better": better,
        "closed": closed,
        "unknown": unknown,
    }


def baseline_guid(prev_sha256: str) -> str:
    """The SARIF ``run.baselineGuid``: a v5 uuid over the previous file's bytes, the baseline the states are about."""
    from kube_noob.oscal import _uuid

    return _uuid("containment-since-baseline", prev_sha256)


# --- the text view -------------------------------------------------------------------------------------------------


def lines(section: dict[str, Any] | None, exit_now: int | None = None) -> list[str]:
    """The comparison as text: the first lines of the report when `--since` was given."""
    from kube_noob.blast_radius import flat

    if not section:
        return []
    p, t, b = section["previous"], section["summary"], section["bundle"]
    head = (
        f"since '{flat(p['file'])}' ({p['kind']}, its verdict {p['verdict']}): regressed: "
        f"{'true' if t['regressed'] is True else 'false'}; {t['worse']} worse, {t['objectivesWorse']} objective(s) "
        f"worse, {t['reappeared']} path(s) reappeared, {t['newNotContained']} new not contained, {t['notCompared']} "
        f"not compared; the bundle was {b['was']} and is {b['now']}"
    )
    if exit_now is not None:
        head += f" (exit {exit_now})"
    out = [head]

    def some(key: str, show: Any) -> None:
        for x in section[key][:10]:
            out.append("  " + show(x))
        more = max(0, len(section[key]) - 10) + int(section[f"{key}Withheld"])
        if more:
            out.append(f"  and {more} more; --format json lists the first {LISTED}")

    some("worse", lambda w: f"WORSE: '{flat(w['workload'])}' was {w['was']}, now {w['now']}")
    some(
        "objectivesWorse",
        lambda w: (
            f"objective worse: '{flat(w['workload'])}' {flat(w['objective'])} was {w['was'] or '-'}, now {w['now']}"
        ),
    )
    some("pathsReappeared", lambda x: f"REAPPEARED: '{flat(x['workload'])}' {flat(x['objective'])}: {flat(x['path'])}")
    some("newNotContained", lambda w: f"NEW, not contained: '{flat(w['workload'])}' ({w['verdict']})")
    if t["notCompared"]:
        first = section["pathsNotCompared"][0]
        out.append(
            f"  paths not compared: {t['notCompared']} proven path(s) the previous file cannot show were absent "
            f"({flat(first['why'])})"
        )
    for why in section["notComparable"]:
        out.append(f"  NOT COMPARABLE: {flat(why)}")
    some("better", lambda w: f"better, not proof: '{flat(w['workload'])}' was {w['was']}, now {w['now']}")
    c = section["counts"]
    out.append(
        f"  workloads: {c['worse']} worse, {c['better']} better, {c['same']} same, {c['new']} new, {c['gone']} gone; "
        f"paths closed (not proof): {t['closed']}, not decided now: {t['unknown']}"
    )
    gone = [w for w in section["workloads"] if w["change"] == "gone"]
    if gone:
        names = ", ".join(f"'{flat(w['workload'])}'" for w in gone[:10])
        out.append(f"  gone: {names}" + (f" and {len(gone) - 10} more" if len(gone) > 10 else ""))
    out += [f"  note: {flat(n)}" for n in section["notes"]]
    return out


__all__ = ["MAX_BYTES", "Previous", "SinceError", "baseline_guid", "compare", "lines", "load", "owners", "summary"]
