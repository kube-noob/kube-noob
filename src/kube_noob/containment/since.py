"""What changed since the last review (G523): `posture contain --since PREVIOUS`.

Between two reviews a team asks one question of a containment report: what got worse? `--since PREVIOUS` compares
this run with a JSON report an earlier `posture contain --format json` wrote, or with the verdicts a G517 receipt or
a G521 attestation binds, and adds a ``since`` section:

- per workload, the previous verdict, the current one and the change (``worse``, ``not-decided-now`` -- proven not
  contained then, no verdict now, which is never ``better`` -- ``better``, ``same``, ``new``, ``gone``), with each
  objective's change;
- ``pathsReappeared``: a proven path now whose key -- objective, from, relation and destination, with the time and
  the pod name a piece of evidence writes taken out (`path_key`) -- the previous report did not list for that workload;
- ``pathsNotCompared``: a proven path now that the previous file cannot show was absent -- a receipt or attestation
  records verdicts, not paths, and a report that withheld a workload's reasons does not list all of its paths;
- ``pathsClosed``: listed before, not proven now, and READ ABSENT now -- this run has an edge for that path whose
  reading is absent, on an objective it decided with no reading of it undetermined, with every evidence stream the
  previous run read and nothing it was given left unread. Never proof. ``pathsUnknown`` holds every other path gone:
  no reading of it now (evidence that saw it once and was not given, or saw nothing this time, is not an absence), a
  reading not decided, an undetermined objective or reading, a dropped stream or an unread input;
- ``newNotContained``: a workload the previous file did not have whose verdict is not contained. An exported Pod
  whose owner (G516's ownerReferences rule) was in the previous file is counted under its owner only when no
  objective of the Pod reads worse than the owner's and every path proven for it is proven for the owner too: an
  ownerReference is the Pod's own claim;
- ``gapsNew``: a reason the report is undetermined (by source and kind) the previous report did not have;
- ``comparable``: false, with the reasons, when the previous file names another kube-noob release, or none, other
  accepted assumptions, another profile, another CNI, or other evidence streams. The comparison is still made.

``summary`` holds the counts and two booleans a CI reads together: ``regressed`` (something observed got worse) and
``checked`` (the comparison could be made in full: comparable, every path compared, nothing unknown). ``regressed:
false`` with ``checked: false`` is "could not tell", never "no regression". A verdict that got better, and a path
closed, are listed and prove nothing, as in G517. The exit code is always the assessment's: a comparison neither raises
it (anything that got worse already makes the assessment exit 1 or 5) nor lowers it (a ratchet that passed a
not-contained bundle because it was not-contained last time too is a pass on a bad verdict).

Workloads are compared by Kind/namespace/name, as the report keys them: a workload renamed is ``gone`` and ``new``.
The previous file is a reporting baseline, not a bound one: nothing but its own shape is checked, so a gate holds a
run to a receipt with ``--verify-receipt``, not to a report with ``--since``.
"""

from __future__ import annotations

import hashlib
import re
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
CHANGES = ("worse", "not-decided-now", "better", "same", "new", "gone")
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
CHECKED_FALSE = (
    "checked: false means the comparison could not be made in full -- the runs are not comparable, or a path or a gap "
    "could not be compared or read: it is 'could not tell', never 'no regression'"
)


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
    #: workload -> {(objective, path key): path as written} of its proven paths; None when the file records none.
    paths: dict[str, dict[tuple[str, str], str]] | None
    #: workload -> how many reasons the report withheld, when its listed paths may not be all of them.
    incomplete: dict[str, int] = field(default_factory=dict)
    profile: dict[str, Any] = field(default_factory=dict)
    release: str | None = None
    streams: set[str] | None = None
    #: (source, kind) of every reason the previous report was undetermined that no workload carries; None when the
    #: file does not record them (a receipt).
    gaps: set[tuple[str, str]] | None = None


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


#: What evidence writes into a path's destination about one sighting, not about the path: when it was seen, and which
#: of the workload's pods (rt29 M2: the same flow a day later read as reappeared and closed). A Pod's own spec fields
#: are its owner's template's, so the template prefix is one too.
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")
_POD = re.compile(r"\bpod (?!at\b)[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?")
_TEMPLATE = re.compile(r"\bspec\.(?:jobTemplate\.spec\.)?template\.spec\.")


def path_key(label: str) -> str:
    """A path as it is compared: objective, from, relation and destination, with the sighting's time and pod name
    and a template's prefix taken out. The path as written is kept beside it, as metadata."""
    out = _TIME.sub("<time>", label).replace("an unknown time", "<time>")
    return _TEMPLATE.sub("spec.", _POD.sub("pod <pod>", out))


def _paths_of(w: dict[str, Any], where: str) -> tuple[dict[tuple[str, str], str], int]:
    """(the workload's proven paths as (objective, path), how many reasons were withheld so the set may be short).

    From its edges when the report kept them, else every reason, else the reasons it lists: a proven path is the
    reason ``RC-n: path out: <from> <relation> <to>`` `model.decide` writes for every objective naming it."""
    edges = w.get("edges")
    if edges is not None:
        if not isinstance(edges, list):
            raise _refuse(where, f"the edges of {w.get('workload')!r} are not a list")
        out: dict[tuple[str, str], str] = {}
        for e in edges:
            if not isinstance(e, dict) or not isinstance(e.get("objective"), str):
                raise _refuse(where, f"an edge of {w.get('workload')!r} is not an edge with an objective")
            if e.get("state") == "holds":
                out[(e["objective"], path_key(_label(e)))] = _label(e)
        return out, 0
    every = w.get("everyReason")
    reasons = every if every is not None else w.get("reasons", [])
    withheld = 0 if every is not None else w.get("reasonsWithheld", 0)
    if not isinstance(reasons, list) or [r for r in reasons if not isinstance(r, str)]:
        raise _refuse(where, f"the reasons of {w.get('workload')!r} are not a list of sentences")
    if not isinstance(withheld, int) or isinstance(withheld, bool) or withheld < 0:
        raise _refuse(where, f"reasonsWithheld of {w.get('workload')!r} is not a count")
    found: dict[tuple[str, str], str] = {}
    for r in reasons:
        oid, sep, rest = r.partition(": ")
        if sep and rest.startswith(_PATH_OUT):
            found[(oid, path_key(rest.removeprefix(_PATH_OUT)))] = rest.removeprefix(_PATH_OUT)
    return found, withheld


def _state(value: Any, where: str, what: str, allowed: tuple[str, ...] | dict[str, int] = STATES) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise _refuse(where, f"{what} is {value!r}, not a state this kube-noob reads")
    return value


def _objectives(value: Any, where: str, ref: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise _refuse(where, f"the objectives of {ref!r} are not a mapping")
    return {str(k): _state(v, where, f"objective {k} of {ref!r}", RANK) for k, v in value.items()}


def _strings(value: Any, where: str, what: str) -> list[str]:
    if not isinstance(value, list) or [v for v in value if not isinstance(v, str)]:
        raise _refuse(where, f"{what} is not a list of names")
    return list(value)


def _shape(doc: dict[str, Any], where: str) -> None:
    """Refuse (exit 4) a report section of the wrong type before anything reads it (rt29 L1, L2): a count where a
    list belongs was a crash, and a number where an evidence section belongs read as that evidence given."""
    inp = doc.get("input")
    if not isinstance(inp, dict):
        raise _refuse(where, "the report's input section is not a mapping")
    for key in ("refused", "notRead"):
        if not isinstance(inp.get(key, []), list):
            raise _refuse(where, f"input.{key} is not a list")
    for key in ("runtime", "sensors", "cloud", "evidence"):
        section = doc.get(key)
        if section is not None and not isinstance(section, dict):
            raise _refuse(where, f"the report's {key} section is neither null nor a mapping")
        if isinstance(section, dict) and not isinstance(section.get("reasons", []), list):
            raise _refuse(where, f"{key}.reasons is not a list")
    prof = doc.get("profile")
    if not isinstance(prof, dict):
        raise _refuse(where, "the report has no profile section")
    _strings(prof.get("accepted"), where, "profile.accepted")
    _strings(prof.get("boundary", []), where, "profile.boundary")
    if not isinstance(prof.get("withheld", []), list):
        raise _refuse(where, "profile.withheld is not a list")
    if not isinstance(prof.get("cni"), str | None):
        raise _refuse(where, "profile.cni is neither null nor a name")


def _from_report(doc: dict[str, Any], where: str, digest: str) -> Previous:
    from kube_noob.containment import export

    _shape(doc, where)
    verdict = _state(doc.get("verdict"), where, "the report's verdict")
    raw = doc.get("workloads")
    if not isinstance(raw, list):
        raise _refuse(where, "the report has no workloads list")
    workloads: dict[str, str] = {}
    objectives: dict[str, dict[str, str]] = {}
    paths: dict[str, dict[tuple[str, str], str]] = {}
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
    prof = doc["profile"]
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
        streams={name for key, name in _STREAMS if isinstance(doc.get(key), dict)},
        gaps={(g["source"], g["kind"]) for g in export.gaps(doc) if g["source"] != "workload"},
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


def compared(prev: Previous) -> dict[str, frozenset[tuple[str, str]]] | None:
    """workload -> the (objective, path key) of each path the previous file proved: the paths this run is asked to
    read closed by name (G526), and no others. None when the file records no paths (a receipt, an attestation)."""
    if prev.paths is None:
        return None
    return {ref: frozenset(paths) for ref, paths in prev.paths.items() if paths}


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
    """worse, better, same, new, gone -- or ``not-decided-now``: a proven path out then, no verdict now. That is not
    better (rt29 M3): what was proven was not shown to be gone."""
    if was is None:
        return "new"
    if now is None:
        return "gone"
    if was == "not-contained" and now not in DECIDED:
        return "not-decided-now"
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
    """from, relation and to of a path as a reason writes it, when that can be read back."""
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
) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], set[str]], dict[tuple[str, str], dict[str, str]]]:
    """(proven path key -> the path as written, every reading of each path key by state, path key -> its
    from/relation/to) of a workload in this run's report, which the command assesses with its edges kept
    (`keep_edges`). An absent reading that rests on an assumption ``closes`` does not hold is undetermined, as
    `model.decide` reads it."""
    if not isinstance(w.get("edges"), list):
        # The capped reasons would hide a path past the 50th: this run's report is compared with its edges kept.
        raise ValueError(f"this run's report of {w.get('workload')!r} carries no edges to compare")
    held: dict[tuple[str, str], str] = {}
    states: dict[tuple[str, str], set[str]] = {}
    parts: dict[tuple[str, str], dict[str, str]] = {}
    for e in w["edges"]:
        label = _label(e)
        key = (str(e.get("objective")), path_key(label))
        read = str(e.get("state"))
        if read == "absent" and {str(x) for x in e.get("assumptions") or []} - closes:
            read = "undetermined"
        states.setdefault(key, set()).add(read)
        parts[key] = {"from": str(e.get("from")), "relation": str(e.get("relation")), "to": str(e.get("to"))}
        if e.get("state") == "holds":
            held[key] = label
    return held, states, parts


def _counted_under(
    ref: str, owners_here: list[str], prev: Previous, now: dict[str, dict[str, Any]], closes: frozenset[str]
) -> str | None:
    """The owner a new Pod is counted under, or None. Only when the owner was in the previous review, no objective of
    the Pod reads worse than the owner's, and every path proven for the Pod is one proven for the owner too (its own
    name read as the owner's): an ownerReference is the Pod's own claim, and a claim never hides a path (rt29 H1)."""
    pod_objectives = now[ref]["objectives"]
    pod_held, _, _ = _now_paths(now[ref], closes)
    for owner in owners_here:
        if owner not in prev.workloads:
            continue
        theirs = now[owner]["objectives"]
        worse_than_owner = [
            oid for oid, st in pod_objectives.items() if RANK[str(st)] < RANK[str(theirs.get(oid, "contained"))]
        ]
        if worse_than_owner:
            continue
        owner_held, _, _ = _now_paths(now[owner], closes)
        as_owner = {
            (oid, path_key(label.replace(f"workload:{ref}", f"workload:{owner}")))
            for (oid, _k), label in pod_held.items()
        }
        if as_owner - set(owner_held):
            continue
        return owner
    return None


def compare(
    prev: Previous,
    report: dict[str, Any],
    *,
    owned_by: dict[str, list[str]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(the report's ``since`` section, the baseline the SARIF export reads: ``guid``, ``rows`` -- (workload,
    objective) -> the result's baselineState, empty when the previous file cannot show it, and its ``since`` record --
    and ``gaps``, the previous report's own undetermined reasons by (source, kind), or None when the file records
    none). ``report`` is this run's, with each workload's edges; ``owned_by``: `owners` of this run's input."""
    from kube_noob.containment import export
    from kube_noob.containment.peers import BOUNDARY

    owned_by = owned_by or {}
    prof: dict[str, Any] = report["profile"]
    closes = frozenset(str(a) for a in prof.get("accepted") or []) | {
        f"{BOUNDARY}{b}" for b in prof.get("boundary") or []
    }
    now = {str(w["workload"]): w for w in report["workloads"]}
    now_verdicts = {ref: str(w["verdict"]) for ref, w in now.items()}
    streams = {name for key, name in _STREAMS if isinstance(report.get(key), dict)}
    dropped = sorted(prev.streams - streams) if prev.streams is not None else []
    gaps_now = [g for g in export.gaps(report) if g["source"] != "workload"]
    left_unread = (
        f"this run could not read everything it was given ({gaps_now[0]['source']}: {gaps_now[0]['why']})"
        if gaps_now
        else ""
    )
    # A reason the report is undetermined that the previous one did not have is a regression whatever the previous
    # verdict was (rt29 H4). A receipt records none: then only a contained previous review shows there were none.
    gaps_new: list[dict[str, Any]] = []
    gaps_not_compared: list[dict[str, Any]] = []
    seen_gap: set[tuple[str, str]] = set()
    for g in gaps_now:
        key = (str(g["source"]), str(g["kind"]))
        if key in seen_gap:
            continue
        seen_gap.add(key)
        shown = {"source": g["source"], "kind": g["kind"], "why": g["why"]}
        if prev.gaps is not None:
            if key not in prev.gaps:
                gaps_new.append(shown)
        elif prev.verdict == "contained":
            gaps_new.append(shown)
        else:
            gaps_not_compared.append({**shown, "why": f"{g['why']} (the previous file records no such reasons)"})

    entries: list[dict[str, Any]] = []
    counts = dict.fromkeys(CHANGES, 0)
    lists: dict[str, list[dict[str, Any]]] = {
        name: []
        for name in (
            "worse",
            "notDecidedNow",
            "better",
            "objectivesWorse",
            "objectivesNotDecidedNow",
            "newNotContained",
            "pathsReappeared",
            "pathsNotCompared",
            "pathsClosed",
            "pathsUnknown",
        )
    }
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    under_owner: dict[str, str] = {}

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
                lists["objectivesWorse"].append({"workload": ref, "objective": oid, "was": a, "now": b})
            elif c == "not-decided-now":
                lists["objectivesNotDecidedNow"].append({"workload": ref, "objective": oid, "was": a, "now": b})
        entry: dict[str, Any] = {"workload": ref, "was": was, "now": is_now, "change": moved}
        if obj_changes:
            entry["objectives"] = obj_changes
        owners_here = [o for o in owned_by.get(ref, []) if o in now]
        if owners_here:
            entry["owner"] = owners_here[0]
        if moved in ("worse", "better", "not-decided-now"):
            listed_as = {"worse": "worse", "better": "better", "not-decided-now": "notDecidedNow"}[moved]
            lists[listed_as].append({"workload": ref, "was": was, "now": is_now})
        if moved == "new" and is_now != "contained":
            owner = _counted_under(ref, owners_here, prev, now, closes)
            if owner is not None:
                entry["countedUnder"] = owner
                under_owner[ref] = owner
            else:
                held_new, _, _ = _now_paths(now[ref], closes)
                labels = sorted(f"{o}: {p}" for (o, _k), p in held_new.items())
                lists["newNotContained"].append(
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
        # An objective any reading of which is undetermined now -- a field of the wrong shape, runtime state the spec
        # does not explain, an unread binding -- closes nothing, whatever reads its path absent (rt32 M1).
        open_now = {oid for (oid, _k), read in readings.items() if "undetermined" in read}
        listed = prev.paths.get(ref, {}) if prev.paths is not None else None
        row_new: dict[str, list[str]] = {}
        row_unsure: dict[str, int] = {}
        row_gone: dict[str, int] = {}
        for key in sorted(held):
            oid, label = key[0], held[key]
            shown = {"workload": ref, "objective": oid, **parts[key], "path": label, "key": key[1]}
            if listed is not None and key in listed:
                continue
            if then_obj.get(oid) == "contained":
                # A path that holds makes every objective naming it not contained: one contained before had none.
                lists["pathsReappeared"].append({**shown, "previousObjective": "contained"})
                row_new.setdefault(oid, []).append(label)
            elif listed is None:
                lists["pathsNotCompared"].append({**shown, "why": VERDICTS_ONLY})
                row_unsure[oid] = row_unsure.get(oid, 0) + 1
            elif ref in prev.incomplete:
                why = (
                    f"the previous report withheld {prev.incomplete[ref]} reason(s) of this workload, so it does not "
                    "show the path was absent"
                )
                lists["pathsNotCompared"].append({**shown, "why": why})
                row_unsure[oid] = row_unsure.get(oid, 0) + 1
            else:
                lists["pathsReappeared"].append({**shown, "previousObjective": then_obj.get(oid)})
                row_new.setdefault(oid, []).append(label)
        for key in sorted(set(listed or {}) - set(held)):
            oid, label = key[0], (listed or {})[key]
            shown = {"workload": ref, "objective": oid, **_split(label), "path": label, "key": key[1]}
            state = now_obj.get(oid)
            read = readings.get(key, set())
            # Closed only on a reading that says absent: an absence of evidence is not an absent path (rt29 H2).
            why = ""
            if left_unread:
                why = left_unread
            elif dropped:
                why = f"evidence read then and not now: {', '.join(dropped)}"
            elif state not in DECIDED:
                why = f"its objective is {state or 'not reported'} now"
            elif not read:
                why = "nothing read now says the path is absent; a path no evidence shows again is not shown closed"
            elif read != {"absent"}:
                why = "the path was read now and not decided"
            elif oid in open_now:
                why = f"another reading of {oid} is undetermined now, so its absent reading of this path is not trusted"
            if why:
                lists["pathsUnknown"].append({**shown, "why": why})
            else:
                lists["pathsClosed"].append(shown)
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
            if b == "contained":
                continue
            owner = under_owner.get(ref)
            if owner is not None:
                # Counted under its owner, so the result is as new as the owner's: the summary and SARIF agree.
                theirs = rows.get((owner, oid), {"baselineState": "unchanged"})
                rows[(ref, oid)] = {
                    "baselineState": theirs["baselineState"],
                    "since": {"workload": "new", "countedUnder": owner, "objectiveNow": b},
                }
                continue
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
    if lists["better"] or bundle["change"] == "better":
        notes.append(BETTER_IS_NOT_PROOF)
    if lists["pathsClosed"]:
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
    n = {name: len(values) for name, values in lists.items()}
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
            comparable=len(incomparable) == 0,
            worse=n["worse"],
            objectives_worse=n["objectivesWorse"],
            bundle_worse=bundle["change"] == "worse",
            not_decided_now=n["notDecidedNow"],
            objectives_not_decided_now=n["objectivesNotDecidedNow"],
            bundle_not_decided_now=bundle["change"] == "not-decided-now",
            reappeared=n["pathsReappeared"],
            new_not_contained=n["newNotContained"],
            gaps_new=len(gaps_new),
            not_compared=n["pathsNotCompared"],
            gaps_not_compared=len(gaps_not_compared),
            unknown=n["pathsUnknown"],
            better=n["better"],
            closed=n["pathsClosed"],
            gone=counts["gone"],
        ),
    }
    _capped("workloads", entries, section)
    for name, values in lists.items():
        _capped(name, values, section)
    _capped("gapsNew", gaps_new, section)
    _capped("gapsNotCompared", gaps_not_compared, section)
    section["betterIsNotProof"] = BETTER_IS_NOT_PROOF
    section["closedIsNotProof"] = CLOSED_IS_NOT_PROOF
    section["checkedFalseMeans"] = CHECKED_FALSE
    section["notes"] = notes
    return section, {"guid": baseline_guid(prev.sha256), "rows": rows, "gaps": prev.gaps}


def summary(
    *,
    comparable: bool,
    worse: int,
    objectives_worse: int,
    bundle_worse: bool,
    not_decided_now: int,
    objectives_not_decided_now: int,
    bundle_not_decided_now: bool,
    reappeared: int,
    new_not_contained: int,
    gaps_new: int,
    not_compared: int,
    gaps_not_compared: int,
    unknown: int,
    better: int,
    closed: int,
    gone: int,
) -> dict[str, Any]:
    """The comparison as counts and two booleans a CI reads together (rt29 H3):

    - ``regressed``: something observed got worse -- a workload, an objective or the bundle reads worse or is no
      longer decided, a path reappeared, a new workload is not contained, or the report has a reason to be
      undetermined it did not have;
    - ``checked``: the comparison could be made in full -- the two runs are comparable, every proven path could be
      compared, every path gone could be read as closed or not, and every new gap compared.

    ``regressed: false`` with ``checked: false`` is "could not tell", never "no regression". Better, closed and gone
    are counted beside them and decide neither."""
    regressed = worse + objectives_worse + int(bundle_worse) + not_decided_now + objectives_not_decided_now
    regressed += int(bundle_not_decided_now) + reappeared + new_not_contained + gaps_new
    return {
        "regressed": regressed > 0,
        "checked": comparable and not_compared + gaps_not_compared + unknown == 0,
        "comparable": comparable,
        "worse": worse,
        "objectivesWorse": objectives_worse,
        "bundleWorse": bundle_worse,
        "notDecidedNow": not_decided_now,
        "objectivesNotDecidedNow": objectives_not_decided_now,
        "bundleNotDecidedNow": bundle_not_decided_now,
        "reappeared": reappeared,
        "newNotContained": new_not_contained,
        "gapsNew": gaps_new,
        "notCompared": not_compared,
        "gapsNotCompared": gaps_not_compared,
        "unknown": unknown,
        "better": better,
        "closed": closed,
        "gone": gone,
    }


def baseline_guid(prev_sha256: str) -> str:
    """The SARIF ``run.baselineGuid``: a v5 uuid over the previous file's bytes, the baseline the states are about."""
    from kube_noob.oscal import _uuid

    return _uuid("containment-since-baseline", prev_sha256)


# --- the text view -------------------------------------------------------------------------------------------------


def _word(value: Any) -> str:
    """true or false for a JSON boolean, and nothing else: 1 equals True in Python and is not a boolean."""
    if value is True:
        return "true"
    return "false" if value is False else "unreadable"


def headline(summary_: dict[str, Any]) -> str:
    """``regressed`` and ``checked``, together, in the words every renderer leads with (rt29 H3)."""
    regressed, checked = (_word(summary_.get("regressed")), _word(summary_.get("checked")))
    out = f"regressed: {regressed}, checked: {checked}"
    if checked != "true":
        out += " (could not tell in full: not 'no regression')"
    return out


def lines(section: dict[str, Any] | None, exit_now: int | None = None) -> list[str]:
    """The comparison as text: the first lines of the report when `--since` was given."""
    from kube_noob.blast_radius import flat

    if not section:
        return []
    p, t, b = section["previous"], section["summary"], section["bundle"]
    head = (
        f"since '{flat(p['file'])}' ({p['kind']}, its verdict {p['verdict']}): {headline(t)}; {t['worse']} worse, "
        f"{t['notDecidedNow']} no longer decided, {t['objectivesWorse']} objective(s) worse, {t['reappeared']} "
        f"path(s) reappeared, {t['newNotContained']} new not contained, {t['gapsNew']} new gap(s), {t['gone']} gone, "
        f"{t['notCompared']} not compared, {t['unknown']} unknown; the bundle was {b['was']} and is {b['now']}"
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
    some("notDecidedNow", lambda w: f"NO LONGER DECIDED: '{flat(w['workload'])}' was {w['was']}, now {w['now']}")
    some(
        "objectivesWorse",
        lambda w: (
            f"objective worse: '{flat(w['workload'])}' {flat(w['objective'])} was {w['was'] or '-'}, now {w['now']}"
        ),
    )
    some(
        "objectivesNotDecidedNow",
        lambda w: (
            f"objective no longer decided: '{flat(w['workload'])}' {flat(w['objective'])} was {w['was']}, "
            f"now {w['now']}"
        ),
    )
    some("pathsReappeared", lambda x: f"REAPPEARED: '{flat(x['workload'])}' {flat(x['objective'])}: {flat(x['path'])}")
    some("newNotContained", lambda w: f"NEW, not contained: '{flat(w['workload'])}' ({w['verdict']})")
    some("gapsNew", lambda g: f"NEW GAP: ({flat(g['source'])}) {flat(g['why'])}")
    if t["notCompared"]:
        first = section["pathsNotCompared"][0]
        out.append(
            f"  paths not compared: {t['notCompared']} proven path(s) the previous file cannot show were absent "
            f"({flat(first['why'])})"
        )
    some("gapsNotCompared", lambda g: f"gap not compared: ({flat(g['source'])}) {flat(g['why'])}")
    some(
        "pathsUnknown",
        lambda x: f"unknown: '{flat(x['workload'])}' {flat(x['objective'])}: {flat(x['path'])}; {flat(x['why'])}",
    )
    for why in section["notComparable"]:
        out.append(f"  NOT COMPARABLE: {flat(why)}")
    some("better", lambda w: f"better, not proof: '{flat(w['workload'])}' was {w['was']}, now {w['now']}")
    c = section["counts"]
    out.append(
        f"  workloads: {c['worse']} worse, {c['not-decided-now']} no longer decided, {c['better']} better, "
        f"{c['same']} same, {c['new']} new, {c['gone']} gone; paths closed (not proof): {t['closed']}"
    )
    gone = [w for w in section["workloads"] if w["change"] == "gone"]
    if gone:
        names = ", ".join(f"'{flat(w['workload'])}'" for w in gone[:10])
        out.append(f"  gone: {names}" + (f" and {len(gone) - 10} more" if len(gone) > 10 else ""))
    out += [f"  note: {flat(n)}" for n in section["notes"]]
    if t["checked"] is not True:
        out.append(f"  note: {flat(section['checkedFalseMeans'])}")
    return out


__all__ = [
    "MAX_BYTES",
    "Previous",
    "SinceError",
    "baseline_guid",
    "compare",
    "headline",
    "lines",
    "load",
    "owners",
    "path_key",
    "summary",
]
