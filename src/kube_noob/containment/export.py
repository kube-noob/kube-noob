"""The containment report as SARIF 2.1.0 and as OSCAL assessment-results (G518).

Two more views of the dict `posture contain` prints, for the two readers an authorization package has: a code-scanning
or findings importer (SARIF) and a GRC tool (OSCAL). Neither decides anything. Both are built from :func:`rows`, one
row per workload and objective in the report, so the text view, the JSON, the page and these two cannot count
differently.

What survives the export, because a list of results says "nothing found" only by being empty:

- a workload objective that is ``not-contained`` is an ``error`` result (``kind: fail``) naming each path that holds;
- one that is anything else but ``contained`` -- ``undetermined``, ``contradicted``, ``not evaluated``, or a word this
  module does not know -- is a ``warning`` result with ``kind: review``, as the audit's SARIF writes a file it did not
  read, and ``properties.state`` says which. It is never dropped and never a pass;
- a reason the REPORT is undetermined that belongs to no workload (an object refused, an evidence file nobody read,
  no workload at all) is a result too, under :data:`UNDETERMINED_RULE`;
- ``contained`` writes no result, and the run's invocation carries every workload's verdict, the report's verdict,
  its exit code and the counts, so an empty ``results`` beside ``verdict: contained`` is a statement and an empty
  ``results`` alone is not one.

In OSCAL every row is an observation whose ``state`` property is the report's own word. A finding is per NIST SP
800-53 control, because a finding may target only a control's objective: ``not-satisfied`` when a mapped objective
has a proven path out on any workload, ``satisfied`` only when every mapped row is contained and nothing about the
report is undetermined, and otherwise NO finding -- the control is named under ``exclude-controls`` and in a
``control-not-determined`` property, which is `kube_noob.oscal`'s rule for evidence that was not gathered (G335).

Three things an assessor asks of either document, and where each is (G518):

- *why* an objective is undetermined, as data and not a sentence: every reason is a record (``reasonDetails`` in
  SARIF, ``reason`` properties in OSCAL) with a ``kind`` from :data:`REASON_KINDS`, the path it is about, the
  assumptions nobody accepted, and the source it was read from -- the locator and the SHA-256 of that input;
- *which run*: :func:`run_id` is a v5 uuid over the manifests' digest, every evidence digest, the accepted
  assumptions and the release, so the same inputs give the same id and nothing in SARIF is a clock or a random
  number (OSCAL's schema requires one timestamp; every uuid in it is derived from content);
- *deficiency or gap*: ``classification`` is ``deficiency`` for a proven path out and ``evidence-gap`` for
  everything else that is not contained. A gap is never a failed control: SARIF says ``kind: review``, and OSCAL
  writes no finding for it at all.

The rule metadata, the ATT&CK ids and the NIST ids come from the controls catalogue (`kube_noob.controls`), the one
table; a framework whose ids nobody checked against its publisher is not cited here (`controls.nist_evidence`).
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Any

from kube_noob import __version__

#: The rule for what leaves the report undetermined and belongs to no one workload.
UNDETERMINED_RULE = "kube-noob/containment-undetermined"
#: How many paths, reasons and report-level locations one result lists; the rest is a count beside them.
MAX_LISTED = 50
MAX_LOCATIONS = 100
#: (level, kind) for the one state that is a proven defect; every other state that is not CONTAINED reads
#: :data:`_OPEN`. The audit's SARIF gives `warning` and `kind: review` to a file it could not read (gate.py,
#: NOT_READ_RULE): no verdict was reached about it, a reviewer must look, and it is not a pass.
_PROVEN = {"not-contained": ("error", "fail")}
_OPEN = ("warning", "review")
CONTAINED = "contained"
_PATH_OUT = "path out: "
#: What a not-contained state is, to a reader deciding what to do with it: a confirmed deficiency, or evidence
#: that was not there to decide from. Only the proven state is a deficiency.
DEFICIENCY, EVIDENCE_GAP = "deficiency", "evidence-gap"
#: The kinds a reason can be, read from the verdict's own sentence (`model.decide` writes each one): the prefix
#: that says so, and the kind. A sentence none of them starts is ``other``, never dropped.
REASON_KINDS: tuple[tuple[str, str], ...] = (
    (_PATH_OUT, "path-out"),
    ("readings disagree about ", "readings-disagree"),
    ("path not followed: ", "path-not-followed"),
    ("no path was followed", "no-path-followed"),
    ("not evaluated", "not-evaluated"),
    ("not determined: ", "evidence-undetermined"),
)
_NOT_ACCEPTED = re.compile(r"^(?P<path>.*) \(assumption not accepted: (?P<names>[^()]*)\)\Z", re.DOTALL)


def classification(state: str) -> str:
    """``deficiency`` for the one proven state, ``evidence-gap`` for any other that is not CONTAINED."""
    return {"not-contained": DEFICIENCY}.get(state, EVIDENCE_GAP)


def _detail(reason: str, by_label: dict[str, dict[str, Any]], by_basis: dict[str, str]) -> dict[str, Any]:
    """One reason as a record: its kind, the path, the assumptions nobody accepted, and where it was read."""
    kind, rest = "other", reason
    for prefix, name in REASON_KINDS:
        if reason.startswith(prefix):
            kind, rest = name, reason.removeprefix(prefix)
            break
    out: dict[str, Any] = {"kind": kind, "text": reason}
    if kind in {"no-path-followed", "not-evaluated", "other"}:
        return out
    m = _NOT_ACCEPTED.match(rest) if kind == "evidence-undetermined" else None
    if m:
        out["kind"] = "assumption-not-accepted"
        out["assumptions"] = [a.strip() for a in m["names"].split(",") if a.strip()]
        rest = m["path"]
    out["path"] = rest
    e = by_label.get(rest)
    if e is not None:
        src = e.get("source") or {}
        out["source"] = {
            "kind": str(src.get("kind") or ""),
            "locator": str(src.get("locator") or ""),
            "sha256": str(src.get("inputDigest") or ""),
        }
        out["basis"] = str(e.get("basis") or "")
        if e.get("basis") in by_basis:
            out["runtimeControl"] = by_basis[str(e["basis"])]
    return out


def digests(report: dict[str, Any]) -> dict[str, Any]:
    """Every digest the report holds of what it read: the manifests, each evidence stream, each evidence file."""
    out: dict[str, Any] = {"manifests": str(report.get("inputDigest") or "")}
    for key, name in (("runtime", "audit-log"), ("sensors", "sensor-events"), ("cloud", "cloud-events")):
        section = report.get(key)
        if isinstance(section, dict) and section.get("digest"):
            out[name] = str(section["digest"])
    ev = report.get("evidence")
    if isinstance(ev, dict) and ev.get("files"):
        out["files"] = [
            {"path": str(f.get("path")), "kind": str(f.get("kind")), "sha256": str(f.get("sha256"))}
            for f in ev["files"]
            if isinstance(f, dict)
        ]
    return out


def run_id(report: dict[str, Any]) -> str:
    """A reproducible identifier for this run: a v5 uuid over what was read and under which assumptions, by
    which release. The same manifests, evidence and profile give the same id on any machine, at any time."""
    from kube_noob.oscal import _uuid

    read = digests(report)
    prof: dict[str, Any] = report["profile"] if isinstance(report.get("profile"), dict) else {}
    return _uuid(
        "containment-run",
        __version__,
        str(report.get("schema") or ""),
        read["manifests"],
        *(f"{k}={read[k]}" for k in ("audit-log", "sensor-events", "cloud-events") if k in read),
        *(f"{f['path']}={f['sha256']}" for f in read.get("files") or []),
        *sorted(str(a) for a in prof.get("accepted") or []),
    )


def _runtime_controls() -> dict[str, str]:
    """An evidence reader's ``basis`` line -> the catalogue's runtime control for it. An edge says who read it."""
    from kube_noob.containment import chains, cloud, processes, runtime, sensors

    return {
        runtime.BASIS: "RUN-AUDIT",
        sensors.BASIS: "RUN-SENSOR",
        processes.BASIS: "RUN-PROCESS",
        cloud.BASIS: "RUN-CLOUD",
        chains.BASIS: "RUN-SEQUENCE",
    }


def rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per workload and objective, in the report's order: the ONE list every export counts.

    ``paths`` are the paths that hold (from the edges when the report kept them, else from the reasons), ``runtime``
    the runtime controls whose evidence wrote an edge on this objective (known only with the edges).
    """
    by_basis = _runtime_controls()
    out: list[dict[str, Any]] = []
    for w in report.get("workloads") or []:
        ref = str(w.get("workload"))
        reasons = [str(r) for r in w.get("reasons") or []]
        edges = [e for e in w.get("edges") or [] if isinstance(e, dict)]
        for oid, state in sorted((w.get("objectives") or {}).items()):
            mine = [r.removeprefix(f"{oid}: ") for r in reasons if r.startswith(f"{oid}: ")]
            here = [e for e in edges if e.get("objective") == oid]
            paths: dict[str, dict[str, str]] = {}
            by_label: dict[str, dict[str, Any]] = {}
            for e in here:
                label = f"{e.get('from')} {e.get('relation')} {e.get('to')}"
                # A path read twice keeps the reading that is not "absent": that is the one a reason is about.
                if label not in by_label or by_label[label].get("state") == "absent":
                    by_label[label] = e
                if e.get("state") != "holds":
                    continue
                paths.setdefault(label, {"path": label, "field": str((e.get("source") or {}).get("locator") or "")})
            if not edges:
                for r in mine:
                    if r.startswith(_PATH_OUT):
                        label = r.removeprefix(_PATH_OUT)
                        paths.setdefault(label, {"path": label, "field": ""})
            out.append(
                {
                    "workload": ref,
                    "objective": str(oid),
                    "state": str(state),
                    "verdict": str(w.get("verdict")),
                    "reasons": mine,
                    "details": [_detail(r, by_label, by_basis) for r in mine],
                    "paths": [paths[k] for k in sorted(paths)],
                    "runtime": sorted({by_basis[str(e.get("basis"))] for e in here if e.get("basis") in by_basis}),
                }
            )
    return out


def counts(report: dict[str, Any]) -> dict[str, int]:
    """Workload objectives by state, from :func:`rows`: what every renderer of one report must agree on."""
    out: dict[str, int] = {}
    for r in rows(report):
        out[r["state"]] = out.get(r["state"], 0) + 1
    return dict(sorted(out.items()))


def gaps(report: dict[str, Any]) -> list[tuple[str, str]]:
    """(where, why) for each reason the REPORT is not `contained` that is no one workload's: the report's own lists,
    read once. A report whose verdict is not `contained` with no workload row and no reason to show for it gets one
    row saying so, so a section this module does not know cannot make the export read clean."""
    found: list[tuple[str, str]] = []
    inp: dict[str, Any] = report["input"] if isinstance(report.get("input"), dict) else {}
    if not report.get("workloads"):
        found.append(("input", "no workload in the input: nothing was assessed, which is not a contained verdict"))
    found += [("input", f"refused: {r}") for r in inp.get("refused") or []]
    found += [("input", f"not read: {r}") for r in inp.get("notRead") or []]
    for key, label in (
        ("runtime", "audit log"),
        ("sensors", "sensor events"),
        ("cloud", "cloud events"),
        ("evidence", "evidence"),
    ):
        section = report.get(key)
        if isinstance(section, dict):
            found += [(label, str(r)) for r in section.get("reasons") or []]
    verdict = str(report.get("verdict"))
    open_rows = [r for r in rows(report) if r["state"] != CONTAINED]
    if verdict != CONTAINED and len(found) == 0 and len(open_rows) == 0:
        found.append(("report", f"the report's verdict is {verdict} and it names no workload or input as the reason"))
    return found


#: A report-level reason's kind, by where the report states it.
_GAP_KINDS = {
    "input": "input-not-read",
    "audit log": "evidence-not-usable",
    "sensor events": "evidence-not-usable",
    "cloud events": "evidence-not-usable",
    "evidence": "evidence-not-read",
    "report": "reason-not-recorded",
}


def _gap_kind(source: str, why: str) -> str:
    if source == "input" and why.startswith("no workload"):
        return "no-workload"
    if source == "input" and why.startswith("refused: "):
        return "input-refused"
    return _GAP_KINDS.get(source, "other")


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]


def _catalogue() -> dict[str, Any]:
    from kube_noob import controls

    return {c.id: c for c in controls.controls()}


def _rule(c: Any, level: str) -> dict[str, Any]:
    """A SARIF reportingDescriptor for one catalogue control: its question, what it checks, ATT&CK and NIST ids."""
    from kube_noob import controls
    from kube_noob.gate import INFO_URI

    cited = controls.nist_evidence(c.id)
    helps = ["Checks: " + "; ".join(c.checks) + "."]
    if c.closes_under:
        helps.append("Closes under the assumptions a profile accepts: " + ", ".join(c.closes_under) + ".")
    if c.evidence:
        helps.append("Evidence that can take the verdict away: " + ", ".join(c.evidence) + ".")
    helps.append(
        "An undetermined result is not a pass: supply the input or accept the assumption the report names, and run "
        f"`{c.command}` again."
    )
    props: dict[str, Any] = {
        "tags": [
            "security",
            "kubernetes",
            "containment",
            *(f"attack/{t}" for t in c.attack),
            *(f"NIST-800-53/{n}" for n in cited.get("800-53", ())),
            *(f"NIST-800-190/{n}" for n in cited.get("800-190", ())),
        ],
        "family": c.family,
        "attacks": list(c.attacks),
    }
    if c.attack:
        props["attack"] = [
            {"id": t, "name": controls.TECHNIQUES[t][0], "url": controls._technique_url(t)} for t in c.attack
        ]
    # Absent, never empty, when the table cites nothing checked: an empty list reads "checked, maps to nothing".
    for framework, ids in cited.items():
        props[f"nist-{framework}"] = ids
    return {
        "id": c.id,
        "name": re.sub(r"[^A-Za-z0-9]+", "", c.title.title())[:100] or c.id,
        "shortDescription": {"text": c.title},
        "fullDescription": {"text": c.question},
        "help": {"text": " ".join(helps)[:4000]},
        "helpUri": INFO_URI + "/blob/main/docs/runtime-security.md",
        "defaultConfiguration": {"level": level},
        "properties": props,
    }


def _locations(ref: str, where: dict[str, dict[str, Any]], files: list[str]) -> list[dict[str, Any]]:
    """The manifest file (and the line its document starts on) of a workload when the caller knows it; else the one
    input file; else ``manifests``, as the audit's SARIF anchors a result about the whole input."""
    from kube_noob.gate import _artifact

    at = where.get(ref)
    logical = [{"fullyQualifiedName": ref, "kind": "resource"}]
    if at and at.get("uri"):
        physical: dict[str, Any] = {"artifactLocation": _artifact(str(at["uri"]))}
        if isinstance(at.get("line"), int) and at["line"] >= 1:
            physical["region"] = {"startLine": int(at["line"])}
        return [{"physicalLocation": physical, "logicalLocations": logical}]
    uri = files[0] if len(files) == 1 else "manifests"
    return [{"physicalLocation": {"artifactLocation": _artifact(uri)}, "logicalLocations": logical}]


def sarif(
    report: dict[str, Any], *, where: dict[str, dict[str, Any]] | None = None, files: list[str] | None = None
) -> dict[str, Any]:
    """SARIF 2.1.0 for a containment report. ``where``: workload -> ``{uri, line, document}`` for the workloads
    whose manifest the caller can name; ``files``: the input files, for a result about no one workload."""
    from kube_noob.containment.model import KNOWN_OBJECTIVES
    from kube_noob.gate import INFO_URI, SARIF_SCHEMA, _artifact

    where, files = where or {}, [f for f in files or [] if f]
    cat = _catalogue()
    table = rows(report)
    run = run_id(report)
    rules: dict[str, dict[str, Any]] = {oid: _rule(cat[oid], "error") for oid in KNOWN_OBJECTIVES}
    used = {rc for r in table for rc in r["runtime"]}
    for cid in cat:
        if cid in used:
            rules[cid] = _rule(cat[cid], "warning")
    results: list[dict[str, Any]] = []
    for r in table:
        if r["state"] == CONTAINED:
            continue
        level, kind = _PROVEN.get(r["state"], _OPEN)
        oid, ref = r["objective"], r["workload"]
        if oid not in rules:  # an objective this release's catalogue does not name is still a result
            rules[oid] = {"id": oid, "shortDescription": {"text": f"Containment objective {oid}"}}
        shown = "; ".join(r["reasons"][:3]) or "the report gives no reason"
        more = f" (and {len(r['reasons']) - 3} more)" if len(r["reasons"]) > 3 else ""
        locations = _locations(ref, where, files)
        props: dict[str, Any] = {
            "workload": ref,
            "objective": oid,
            "state": r["state"],
            "classification": classification(r["state"]),
            "workloadVerdict": r["verdict"],
            "reasons": r["reasons"][:MAX_LISTED],
            # The same reasons as records: kind, path, assumptions not accepted, and the source with its digest.
            "reasonDetails": r["details"][:MAX_LISTED],
            "inputDigest": report.get("inputDigest"),
            "runId": run,
        }
        if len(r["reasons"]) > MAX_LISTED:
            props["reasonsWithheld"] = len(r["reasons"]) - MAX_LISTED
        at = where.get(ref) or {}
        if isinstance(at.get("document"), int):
            props["document"] = at["document"]
        if r["runtime"]:
            props["runtimeControls"] = r["runtime"]
        result: dict[str, Any] = {
            "ruleId": oid,
            "ruleIndex": list(rules).index(oid),
            "level": level,
            "kind": kind,
            "message": {"text": f"{ref}: {oid} is {r['state']}: {shown}{more}"[:2000]},
            "locations": locations,
            "partialFingerprints": {"kubeNoob/v1": _fingerprint("containment", oid, ref)},
            "properties": props,
        }
        if r["paths"]:
            props["paths"] = r["paths"][:MAX_LISTED]
            if len(r["paths"]) > MAX_LISTED:
                props["pathsWithheld"] = len(r["paths"]) - MAX_LISTED
            result["relatedLocations"] = [
                {
                    "id": i,
                    "message": {"text": (_PATH_OUT + p["path"])[:1000]},
                    "physicalLocation": locations[0]["physicalLocation"],
                    "logicalLocations": [
                        {"fullyQualifiedName": f"{ref}:{p['field']}" if p["field"] else ref, "kind": "member"}
                    ],
                }
                for i, p in enumerate(r["paths"][:MAX_LISTED], start=1)
            ]
        results.append(result)
    open_report = gaps(report)
    if open_report:
        rules[UNDETERMINED_RULE] = {
            "id": UNDETERMINED_RULE,
            "name": "ContainmentUndetermined",
            "shortDescription": {"text": "The containment report is undetermined"},
            "fullDescription": {
                "text": "Something the verdict needs was not read, or was refused, or no workload was in the input. "
                "The report is undetermined, not contained."
            },
            "help": {
                "text": "Each result names what was not read. Supply it and run `kube-noob posture contain` again; "
                "the absence of a path out in the rest of the input is not a contained verdict."
            },
            "helpUri": INFO_URI + "/blob/main/docs/runtime-security.md",
            "defaultConfiguration": {"level": _OPEN[0]},
            "properties": {"tags": ["kubernetes", "containment", "coverage"]},
        }
        anchors = [{"physicalLocation": {"artifactLocation": _artifact(u)}} for u in files[:MAX_LOCATIONS]] or [
            {"physicalLocation": {"artifactLocation": _artifact("manifests")}}
        ]
        for source, why in open_report:
            results.append(
                {
                    "ruleId": UNDETERMINED_RULE,
                    "ruleIndex": list(rules).index(UNDETERMINED_RULE),
                    "level": _OPEN[0],
                    "kind": _OPEN[1],
                    "message": {"text": f"containment undetermined ({source}): {why}"[:2000]},
                    "locations": anchors,
                    "partialFingerprints": {"kubeNoob/v1": _fingerprint("containment", UNDETERMINED_RULE, source, why)},
                    "properties": {
                        "state": "undetermined",
                        "classification": EVIDENCE_GAP,
                        "source": source,
                        "reasonDetails": [{"kind": _gap_kind(source, why), "text": why, "source": {"kind": source}}],
                        "inputDigest": report.get("inputDigest"),
                        "runId": run,
                    },
                }
            )
    prof: dict[str, Any] = report["profile"] if isinstance(report.get("profile"), dict) else {}
    invocation = {
        "executionSuccessful": True,
        "exitCode": int(report.get("exitCode", 5)),
        "toolExecutionNotifications": [
            {"level": "warning", "message": {"text": f"containment undetermined ({source}): {why}"[:2000]}}
            for source, why in open_report
        ],
        "properties": {
            "schema": report.get("schema"),
            "verdict": report.get("verdict"),
            "exitCode": int(report.get("exitCode", 5)),
            "inputDigest": report.get("inputDigest"),
            "runId": run,
            "digests": digests(report),
            "workloadObjectives": counts(report),
            "deficiencies": len([r for r in table if classification(r["state"]) == DEFICIENCY]),
            "evidenceGaps": len([r for r in table if r["state"] != CONTAINED and r["state"] != "not-contained"])
            + len(open_report),
            "workloads": [
                {
                    "workload": w.get("workload"),
                    "verdict": w.get("verdict"),
                    "objectives": dict(w.get("objectives") or {}),
                }
                for w in report.get("workloads") or []
            ],
            "acceptedAssumptions": list(prof.get("accepted") or []),
            "notEvaluated": list(report.get("notEvaluated") or []),
        },
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kube-noob",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "columnKind": "unicodeCodePoints",
                # Content-derived, so two runs over the same input are the same run to a store keyed on it.
                "automationDetails": {"id": f"kube-noob/posture-contain/{run}", "guid": run},
                "invocations": [invocation],
            }
        ],
    }


# ---------------------------------------------------------------------------------------------------------- OSCAL


def _control_states(table: list[dict[str, Any]], open_report: list[tuple[str, str]]) -> dict[str, dict[str, Any]]:
    """NIST SP 800-53 control -> what the rows mapped to it say, and the ONE decision every part of the OSCAL
    document reads: ``status`` is ``not-satisfied`` (a mapped objective has a proven path out), ``satisfied`` (every
    mapped row is contained and nothing about the report is undetermined) or ``not-determined`` (anything else,
    which gets an exclusion and no finding)."""
    from kube_noob import controls

    out: dict[str, dict[str, Any]] = {}
    for cid in controls.NIST_800_53:
        objectives = [
            oid
            for oid in controls.NIST
            if oid.startswith("RC-") and cid in controls.nist_evidence(oid).get("800-53", ())
        ]
        if not objectives:
            continue
        mapped = [r for r in table if r["objective"] in objectives]
        proven = [r for r in mapped if r["state"] == "not-contained"]
        closed = [r for r in mapped if r["state"] == CONTAINED]
        unsettled = len(mapped) - len(proven) - len(closed)
        if proven:
            status = "not-satisfied"
        elif len(mapped) == 0 or unsettled > 0 or len(open_report) > 0:
            status = "not-determined"
        else:
            status = "satisfied"
        out[cid] = {
            "objectives": objectives,
            "rows": mapped,
            "proven": len(proven),
            "closed": len(closed),
            "unsettled": unsettled,
            "status": status,
        }
    return out


def _reason_props(d: dict[str, Any]) -> dict[str, Any] | None:
    """One reason as one OSCAL property: ``value`` is its kind (what a program branches on) and ``remarks`` the
    record -- the path, the assumptions not accepted, and the source with its locator and digest."""
    from kube_noob.oscal import _prop

    prop: dict[str, Any] | None = _prop("reason", d["kind"])
    if prop is None:
        return None
    parts = [str(d.get("path") or d["text"])]
    if d.get("assumptions"):
        parts.append("assumptions not accepted: " + ", ".join(d["assumptions"]))
    src = d.get("source")
    if src:
        parts.append(f"read from {src['kind']} at {src['locator']} (sha256:{src['sha256']})")
    if d.get("runtimeControl"):
        parts.append(f"evidence of {d['runtimeControl']}")
    remarks = " ".join("; ".join(parts).split())
    if remarks:
        prop["remarks"] = remarks
    return prop


def assessment_results(
    report: dict[str, Any], *, timestamp: datetime | None = None, import_ap: str | None = None
) -> dict[str, Any]:
    """An OSCAL 1.2.3 assessment-results document for a containment report: the model, the uuid scheme and the
    rule for evidence that was not gathered are `kube_noob.oscal`'s."""
    from kube_noob import controls
    from kube_noob.oscal import (
        _NOT_A_COMPLIANCE_CLAIM,
        NO_PLAN,
        OSCAL_VERSION,
        _prop,
        _stamp,
        _uuid,
        control_id,
        objective_id,
    )

    collected = _stamp(timestamp or datetime.now(UTC))
    cat = _catalogue()
    table = rows(report)
    open_report = gaps(report)
    verdict, code = str(report.get("verdict")), int(report.get("exitCode", 5))
    prof: dict[str, Any] = report["profile"] if isinstance(report.get("profile"), dict) else {}
    accepted = [str(a) for a in prof.get("accepted") or []]
    # The verdict-bearing content is in the key, as in `oscal._scope`: two reports that differ in any row, reason
    # or accepted assumption are two assessments and may not share a uuid.
    scope = "\x1f".join(
        [
            "containment",
            str(report.get("inputDigest") or ""),
            verdict,
            *(f"{r['workload']}|{r['objective']}|{r['state']}" for r in table),
            *(f"{s}|{w}" for s, w in open_report),
            *accepted,
            import_ap or NO_PLAN,
        ]
    )

    observations: list[dict[str, Any]] = []
    by_row: dict[tuple[str, str], str] = {}
    for r in table:
        oid, ref = r["objective"], r["workload"]
        title = cat[oid].title if oid in cat else oid
        cited = controls.nist_evidence(oid)
        said = "; ".join(r["reasons"][:5]) or (
            "every path followed is closed in the input or under an accepted assumption"
            if r["state"] == CONTAINED
            else "the report gives no reason"
        )
        props = [
            _prop("workload", ref),
            _prop("objective", oid),
            _prop("state", r["state"]),
            _prop("classification", "none" if r["state"] == CONTAINED else classification(r["state"])),
            _prop("workload-verdict", r["verdict"]),
            _prop("input-digest", report.get("inputDigest") or ""),
            *(_reason_props(d) for d in r["details"][:MAX_LISTED]),
            *(
                _prop("assumption-not-accepted", name)
                for name in sorted({n for d in r["details"] for n in d.get("assumptions") or []})
            ),
            *(_prop("nist-800-53", n) for n in cited.get("800-53", ())),
            *(_prop("nist-800-190", n) for n in cited.get("800-190", ())),
            *(_prop("runtime-control", rc) for rc in r["runtime"]),
            *(_prop("path-out", p["path"]) for p in r["paths"][:MAX_LISTED]),
        ]
        uid = _uuid("containment-observation", scope, ref, oid)
        by_row[(ref, oid)] = uid
        observations.append(
            {
                "uuid": uid,
                "title": f"{oid} {title}: {ref}",
                "description": f"{ref}: {oid} is {r['state']}. {said}",
                # EXAMINE: manifests, exports and logs were read. Nothing was exercised, so TEST would overstate it.
                "methods": ["EXAMINE"],
                "props": [p for p in props if p is not None],
                "collected": collected,
            }
        )
    for source, why in open_report:
        props = [
            _prop("scope", "report"),
            _prop("state", "undetermined"),
            _prop("classification", EVIDENCE_GAP),
            _prop("source", source),
            _prop("reason", _gap_kind(source, why)),
            _prop("input-digest", report.get("inputDigest") or ""),
        ]
        observations.append(
            {
                "uuid": _uuid("containment-gap", scope, source, why),
                "title": "Containment report undetermined",
                "description": f"The report is undetermined ({source}): {why}",
                "methods": ["EXAMINE"],
                "props": [p for p in props if p is not None],
                "collected": collected,
            }
        )

    decided = _control_states(table, open_report)
    findings: list[dict[str, Any]] = []
    for cid, d in decided.items():
        if d["status"] == "not-determined":
            continue  # evidence that was not gathered: an exclusion, never a finding (G335)
        title = controls.NIST_800_53[cid]
        named = ", ".join(d["objectives"])
        if d["status"] == "not-satisfied":
            reason = "fail"
            description = (
                f"{d['proven']} workload objective(s) mapped to {cid} {title} ({named}) have a proven path out."
            )
        else:
            reason = "pass"
            description = (
                f"All {d['closed']} workload objective(s) mapped to {cid} {title} ({named}) are contained, under "
                f"{len(accepted)} assumption(s) the profile accepts."
            )
        props = [
            _prop("workload-objectives-contained", d["closed"]),
            _prop("workload-objectives-not-contained", d["proven"]),
            _prop("workload-objectives-not-determined", d["unsettled"]),
            *(_prop("containment-objective", o) for o in d["objectives"]),
            *(_prop("assumption-accepted", a) for a in accepted),
        ]
        findings.append(
            {
                "uuid": _uuid("containment-finding", scope, cid),
                "title": f"{cid} {title}",
                "description": f"{description} {_NOT_A_COMPLIANCE_CLAIM}",
                "props": [p for p in props if p is not None],
                "target": {
                    "type": "objective-id",
                    "target-id": objective_id(cid),
                    "status": {"state": d["status"], "reason": reason},
                },
                "related-observations": [
                    {"observation-uuid": u}
                    for u in sorted({by_row[(r["workload"], r["objective"])] for r in d["rows"]})
                ],
            }
        )

    reviewed = [cid for cid, d in decided.items() if d["status"] != "not-determined"]
    excluded = [cid for cid, d in decided.items() if d["status"] == "not-determined"]
    selection: dict[str, Any] = {
        "description": "NIST SP 800-53 Rev. 5 controls a containment objective gives evidence about, where every "
        f"workload objective mapped to the control reached a verdict. {_NOT_A_COMPLIANCE_CLAIM}"
    }
    if reviewed:
        selection["include-controls"] = [{"control-id": control_id(c)} for c in reviewed]
    else:
        # The schema requires a selection, and there is nothing honest to include.
        selection["include-all"] = {}
        selection["description"] = (
            "No control was reviewed by this document: no containment objective mapped to one reached a verdict."
        )
    if excluded:
        selection["exclude-controls"] = [{"control-id": control_id(c)} for c in excluded]
        selection["remarks"] = (
            "Excluded controls have a mapped containment objective that is undetermined, contradicted or not "
            "evaluated on some workload, or the report itself is undetermined. They are neither satisfied nor "
            "unsatisfied here, and the absence of a finding for them is not evidence: "
            + "; ".join(
                f"{c} ({decided[c]['closed']} contained, {decided[c]['unsettled']} not determined)" for c in excluded
            )
            + "."
        )
    tally = counts(report)
    read = digests(report)
    result_props = [
        _prop("run-id", run_id(report)),
        _prop("input-digest", read["manifests"]),
        *(_prop(f"{k}-digest", read[k]) for k in ("audit-log", "sensor-events", "cloud-events") if k in read),
        *(_prop("evidence-file", f"{f['kind']} sha256:{f['sha256']} {f['path']}") for f in read.get("files") or []),
        _prop("verdict", verdict),
        _prop("exit-code", code),
        _prop("workloads", len(report.get("workloads") or [])),
        *(_prop("workload-objectives-" + state.replace(" ", "-"), n) for state, n in tally.items()),
        *(_prop("workload-verdict", f"{w.get('workload')}={w.get('verdict')}") for w in report.get("workloads") or []),
        *(_prop("control-not-determined", control_id(c)) for c in excluded),
    ]
    result: dict[str, Any] = {
        "uuid": _uuid("containment-result", scope),
        "title": "kube-noob containment verdict",
        "description": (
            f"Containment assessment of {len(report.get('workloads') or [])} workload(s) by kube-noob {__version__}: "
            f"the verdict is {verdict} (exit code {code}). Workload objectives by state: "
            + (", ".join(f"{n} {state}" for state, n in tally.items()) or "none")
            + f". {len(reviewed)} control(s) reviewed, {len(excluded)} excluded."
        ),
        "start": collected,
        "end": collected,
        "props": [p for p in result_props if p is not None],
        "reviewed-controls": {"control-selections": [selection]},
    }
    if observations:
        result["observations"] = sorted(observations, key=lambda o: o["uuid"])
    if findings:
        result["findings"] = findings
    remarks = [f"The report is undetermined ({source}): {why}" for source, why in open_report]
    if accepted:
        remarks.append("Assumptions the profile accepts, which a contained state may rest on: " + ", ".join(accepted))
    if remarks:
        result["remarks"] = " ".join(" ".join(remarks).split())
    import_block: dict[str, Any] = {"href": import_ap or NO_PLAN}
    if not import_ap:
        import_block["remarks"] = (
            "No assessment plan was imported. OSCAL requires this field and kube-noob has no plan to point "
            "at: this document is machine-readable evidence about the controls named in it, produced from "
            "manifests, exports and logs, and not an assessment against a plan. Pass your own plan to replace this."
        )
    return {
        "assessment-results": {
            "uuid": _uuid("containment-assessment-results", scope),
            "metadata": {
                "title": "kube-noob posture contain: containment verdict",
                "last-modified": collected,
                "version": __version__,
                "oscal-version": OSCAL_VERSION,
            },
            "import-ap": import_block,
            "results": [result],
        }
    }
