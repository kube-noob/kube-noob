"""A containment receipt, and the gate that reads it (G517): `posture contain --receipt` and `--verify-receipt`.

Change control asks one question of a workload that was reviewed: is what is deployed still what was reviewed, and
is its verdict no worse than the one the review recorded? `posture contain --receipt FILE` writes the answer's
baseline as a `kube-noob.receipt/1` document -- the receipt format `audit --receipt` and `gate --receipt` write, with
``command: "posture contain"`` -- binding the manifests (their digest as read, and one digest per object with what
the API server writes about it left out), the profile and the assumptions it accepts, every evidence file's path and
SHA-256, the canary's nonce and what it witnessed, the `kube-noob collect` marker, the report's own digest, the
verdict per workload with each objective's state, and, after `--fix`, the fixed manifests' digests, their verdict
re-read with the same evidence and the remediation section's counts.

`posture contain --verify-receipt FILE -f MANIFESTS` re-runs the assessment and holds it to the receipt. It fails:

- **manifests-changed**: the manifests' content digest is not the reviewed one (the fixed manifests when the
  receipt was written with ``--fix``), naming each workload whose object changed, appeared or went, and whether its
  verdict got worse;
- **verdict-worse**: a workload, or the bundle, reads worse now than the receipt records;
- **evidence-changed**: an evidence file the receipt binds is missing, or its SHA-256 differs;
- **assumptions-widened**: the profile accepts an assumption, or declares a boundary entry, the receipt's did not.

A verdict that got BETTER is listed and never counted for anything: evidence can only take a verdict away, so a
better reading is a question for a new review and a new receipt, not proof that the old one was too strict. When
nothing failed, the exit code is the worse of this run's verdict and the receipt's, so a better reading cannot turn
the gate into a pass the review did not record. A
receipt that cannot be read, is of another schema or another command, or whose payload does not match its digest is
refused (exit 4) before anything is assessed; a receipt that is not there is exit 2.

Deterministic: the receipt is written without the clock (``receipt.build(clock=False)``), so the same inputs give
the same bytes. The only times in it are those the input supplied (``--collected-at``).

Integrity, not authenticity, as every receipt: SHA-256, no signature. Anybody who can run kube-noob can write a
receipt for the manifests they hold, so a receipt in a repository is as trustworthy as the review of the commit
that added it.
"""

from __future__ import annotations

import copy
from typing import Any

from kube_noob import receipt as rc
from kube_noob.containment.model import EXIT_CODES, STATES, worst

COMMAND = "posture contain"
#: ``payload.scope.kind``: which question a ``posture contain`` receipt answers, so a later shape is refused by name.
KIND = "kube-noob/containment-receipt v1"
FAILURES = ("manifests-changed", "verdict-worse", "evidence-changed", "assumptions-widened")
#: Failures that are a reached verdict (exit 1), and the one that is evidence the check could not get (exit 5).
REACHED = ("manifests-changed", "verdict-worse", "assumptions-widened")
#: What the API server writes about an object, left out of its content digest: a re-export of an unchanged
#: workload must not read as a changed one. ``status`` goes too; a change there that matters to containment is a
#: changed verdict, which is checked on its own.
SERVER_WRITTEN = ("resourceVersion", "uid", "generation", "creationTimestamp", "managedFields", "selfLink")
SERVER_ANNOTATIONS = ("kubectl.kubernetes.io/last-applied-configuration", "deployment.kubernetes.io/revision")
LISTED = 50
BETTER_IS_NOT_PROOF = (
    "a verdict that is better than the receipt records is listed and counts for nothing: evidence can only take a "
    "verdict away, so a better reading needs a new review and a new receipt"
)
NOT_BOUND = {
    "image-layout": "an --image-layout directory is read but not bound: a layout is a directory of blobs, and the "
    "image's digest is what the manifests pin",
}


def _normalised(obj: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(obj)
    out.pop("status", None)
    meta = out.get("metadata")
    if isinstance(meta, dict):
        for key in SERVER_WRITTEN:
            meta.pop(key, None)
        notes = meta.get("annotations")
        if isinstance(notes, dict):
            for key in SERVER_ANNOTATIONS:
                notes.pop(key, None)
    if out.get("kind") == "Secret":
        # Never a digest of a Secret's values: a SHA-256 of a short password is a password to anybody who guesses.
        for key in ("data", "stringData"):
            if key in out:
                out[key] = "(not bound: a Secret's values are never hashed into a receipt)"
    return out


def objects(text: str) -> dict[str, str]:
    """Every document's content digest, keyed by Kind/namespace/name (``#2`` for a second of one name)."""
    from kube_noob import attack_paths as ap
    from kube_noob.yamlio import load_documents

    out: dict[str, str] = {}
    for n, doc in enumerate(load_documents(text), start=1):
        data = doc.data
        if data is None:
            continue
        key = ap.object_ref(data) if isinstance(data, dict) else f"(document {n}, not an object)"
        unique, i = key, 2
        while unique in out:
            unique, i = f"{key}#{i}", i + 1
        out[unique] = rc.digest_of(_normalised(data) if isinstance(data, dict) else data)
    return dict(sorted(out.items()))


def manifests(text: str, report: dict[str, Any]) -> dict[str, Any]:
    found = objects(text)
    return {
        "inputDigest": report["inputDigest"],
        "specDigest": rc.digest_of(found),
        "objects": found,
        "workloads": sorted(str(w["workload"]) for w in report["workloads"]),
    }


def verdict_of(report: dict[str, Any]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for w in report["workloads"]:
        counts[w["verdict"]] = counts.get(w["verdict"], 0) + 1
    return {
        "state": report["verdict"],
        "exitCode": report["exitCode"],
        "counts": dict(sorted(counts.items())),
        "workloads": [
            {"workload": w["workload"], "verdict": w["verdict"], "objectives": dict(sorted(w["objectives"].items()))}
            for w in sorted(report["workloads"], key=lambda w: str(w["workload"]))
        ],
    }


def remediation_counts(section: dict[str, Any] | None) -> dict[str, Any] | None:
    """The remediation section's counts: what was changed, closed, left open and only made undetermined."""
    if not section:
        return None
    listed = section["workloads"]
    return {
        "platform": section["platform"],
        "before": section["before"]["verdict"],
        "after": section["after"]["verdict"],
        "changes": len(section["changes"]) + int(section["changesWithheld"]),
        "manual": len(section["manual"]) + int(section["manualWithheld"]),
        "workloads": len(listed) + int(section["workloadsWithheld"]),
        "closed": sum(len(w["closed"]) for w in listed),
        "stillOpen": sum(len(w["stillOpen"]) for w in listed),
        "nowUndetermined": sum(len(w["nowUndetermined"]) for w in listed),
        "newlyOpen": sum(len(w.get("newlyOpen") or []) for w in listed),
        "countedOver": f"the {len(listed)} workload(s) the section lists",
    }


def canary_of(report: dict[str, Any]) -> dict[str, Any] | None:
    sensed = report.get("sensors") or {}
    seen = sensed.get("canary")
    if not isinstance(seen, dict):
        return None
    return {
        "nonce": seen.get("nonce"),
        "seen": len(seen.get("seen") or []) + int(seen.get("seenWithheld") or 0),
        "nodesSeen": len(seen.get("nodesSeen") or []) + int(seen.get("nodesSeenWithheld") or 0),
        "nodesWithout": len(seen.get("nodesWithout") or []) + int(seen.get("nodesWithoutWithheld") or 0),
        "coverage": sensed.get("coverage"),
    }


def build(
    *,
    report: dict[str, Any],
    given: str,
    inputs: list[dict[str, Any]],
    settings: dict[str, Any],
    profile_sha256: str | None,
    collection: dict[str, Any] | None,
    fixed: tuple[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The receipt for one `posture contain` run. ``fixed``: the --fix output's text and its report, read with the
    same profile and evidence as the input. ``report`` is the report as the command printed it."""
    ev = report.get("evidence")
    scope = {
        "kind": KIND,
        "manifests": manifests(given, report),
        "fixed": manifests(fixed[0], fixed[1]) if fixed else None,
        "reviewed": "fixed" if fixed else "input",
        "profile": {
            "sha256": profile_sha256,
            "accepted": list(report["profile"]["accepted"]),
            "boundary": list(report["profile"]["boundary"]),
            "withheld": list(report["profile"]["withheld"]),
            "cni": report["profile"]["cni"],
        },
        "evidence": None
        if ev is None
        else {
            "files": len(ev["files"]) + int(ev["filesWithheld"]),
            "unrecognised": len(ev["unrecognised"]) + int(ev["unrecognisedWithheld"]),
            "notSupplied": list(ev["notSupplied"]),
            "boundAs": "every file is an input with role evidence, by its path and SHA-256",
        },
        "canary": canary_of(report),
        "collection": collection,
        "remediation": remediation_counts(report.get("remediation")),
        "reportDigest": rc.digest_of(report),
        "notBound": [NOT_BOUND["image-layout"]] if settings.get("imageLayouts") else [],
    }
    verdict = {
        "input": verdict_of(report),
        "fixed": verdict_of(fixed[1]) if fixed else None,
        "exitCode": report["exitCode"],
    }
    return rc.build(
        command=COMMAND,
        inputs=inputs,
        settings=settings,
        scope=scope,
        verdict=verdict,
        replay={
            "supported": False,
            "notSupportedBecause": "a containment receipt is checked with `kube-noob posture contain "
            "--verify-receipt FILE -f MANIFESTS` and the same evidence flags, which re-runs the assessment and "
            "holds it to this receipt",
        },
        clock=False,
        verify_with="kube-noob posture contain --verify-receipt",
    )


# --- verifying -----------------------------------------------------------------------------------------------------


def _refuse(why: str) -> rc.ReceiptError:
    return rc.ReceiptError(f"not a containment receipt this kube-noob reads: {why}")


def accept(doc: dict[str, Any]) -> None:
    """Refuse, before anything is assessed, a receipt `receipt.load` read that is not a containment receipt."""
    payload = doc["payload"]
    if payload.get("command") != COMMAND:
        raise _refuse(f"it is a receipt of `{payload.get('command')}`, not of `{COMMAND}`")
    scope, recorded = payload.get("scope"), payload.get("verdict")
    if not isinstance(scope, dict) or scope.get("kind") != KIND or not isinstance(recorded, dict):
        raise _refuse(f"payload.scope.kind is not {KIND!r}")


def _states(section: Any, where: str) -> tuple[str, dict[str, str]]:
    """(the bundle's state, workload -> state) from a receipt's verdict section, refused when malformed."""
    if not isinstance(section, dict) or not isinstance(section.get("workloads"), list):
        raise _refuse(f"{where} has no workloads list")
    state = section.get("state")
    if state not in STATES:
        raise _refuse(f"{where}.state is {state!r}, not one of {list(STATES)}")
    out: dict[str, str] = {}
    for w in section["workloads"]:
        if not isinstance(w, dict) or not isinstance(w.get("workload"), str) or w.get("verdict") not in STATES:
            raise _refuse(f"{where} holds a workload entry that is not a workload and a verdict")
        out[w["workload"]] = w["verdict"]
    return str(state), out


def _worse(now: str, was: str) -> bool:
    return STATES.index(now) < STATES.index(was)


def check(
    doc: dict[str, Any],
    *,
    report: dict[str, Any],
    given: str,
    accepted: list[str],
    boundary: list[str],
) -> dict[str, Any]:
    """The report's ``receiptCheck``: what moved since the receipt, which failure each is, and the exit code."""
    accept(doc)
    payload = doc["payload"]
    scope, recorded = payload["scope"], payload["verdict"]
    fixed = scope.get("fixed")
    reviewed = fixed if fixed is not None else scope.get("manifests")
    was_section = recorded.get("fixed") if fixed is not None else recorded.get("input")
    if not isinstance(reviewed, dict) or not isinstance(reviewed.get("objects"), dict):
        raise _refuse("the reviewed manifests carry no object digests")
    was_bundle, was = _states(was_section, "verdict.fixed" if fixed is not None else "verdict.input")
    prof = scope.get("profile")
    if not isinstance(prof, dict) or not isinstance(prof.get("accepted"), list):
        raise _refuse("scope.profile.accepted is not a list")

    now_objects = objects(given)
    now_spec = rc.digest_of(now_objects)
    then_objects = {str(k): str(v) for k, v in reviewed["objects"].items()}
    changed = {k for k in set(then_objects) & set(now_objects) if then_objects[k] != now_objects[k]}
    added, removed = set(now_objects) - set(then_objects), set(then_objects) - set(now_objects)
    now = {str(w["workload"]): str(w["verdict"]) for w in report["workloads"]}

    moved: list[dict[str, Any]] = []
    for ref in sorted(set(was) | set(now)):
        if ref in changed:
            change = "changed"
        elif ref in now and ref in was:
            continue
        elif ref in now:
            change = "added"
        else:
            change = "removed"
        before, after = was.get(ref), now.get(ref)
        moved.append(
            {
                "workload": ref,
                "change": change,
                "verdictWas": before,
                "verdictNow": after,
                "worse": before is not None and after is not None and _worse(after, before),
            }
        )
    named = {m["workload"] for m in moved}
    others = sorted(
        [{"object": k, "change": "changed"} for k in changed - named]
        + [{"object": k, "change": "added"} for k in added - named]
        + [{"object": k, "change": "removed"} for k in removed - named],
        key=lambda o: o["object"],
    )
    spec_moved = now_spec != reviewed.get("specDigest")

    worse = [
        {"workload": ref, "was": was[ref], "now": now[ref]}
        for ref in sorted(set(was) & set(now))
        if _worse(now[ref], was[ref])
    ]
    better = [
        {"workload": ref, "was": was[ref], "now": now[ref]}
        for ref in sorted(set(was) & set(now))
        if _worse(was[ref], now[ref])
    ]
    bundle_worse = _worse(str(report["verdict"]), was_bundle)
    bundle_better = _worse(was_bundle, str(report["verdict"]))

    bound = [i for i in payload.get("inputs") or [] if str(i.get("role", "")).startswith("evidence")]
    evidence_problems = rc.check_inputs({"inputs": bound})

    widened = sorted(set(accepted) - {str(a) for a in prof["accepted"]})
    boundary_widened = sorted(set(boundary) - {str(b) for b in prof.get("boundary") or []})

    failures: list[str] = []
    if spec_moved:
        failures.append("manifests-changed")
    if worse or bundle_worse:
        failures.append("verdict-worse")
    if evidence_problems:
        failures.append("evidence-changed")
    if widened or boundary_widened:
        failures.append("assumptions-widened")

    notes: list[str] = []
    version = str((payload.get("tool") or {}).get("version") or "")
    from kube_noob import __version__

    if version != __version__:
        notes.append(
            f"the receipt was written by kube-noob {version or '(unstated)'} and this is {__version__}: a verdict "
            "that reads worse may be the newer readers, and is still a failure"
        )
    if not spec_moved and report["inputDigest"] != reviewed.get("inputDigest"):
        notes.append(
            "the manifests' bytes differ from the reviewed ones and their content does not: only what the API "
            "server writes (status, resourceVersion and the like), the layout or the order changed"
        )
    recorded_canary = (scope.get("canary") or {}).get("nonce")
    now_canary = ((report.get("sensors") or {}).get("canary") or {}).get("nonce")
    if recorded_canary != now_canary:
        notes.append(f"the receipt's canary was {recorded_canary!r} and this run's is {now_canary!r}")
    if better or bundle_better:
        notes.append(BETTER_IS_NOT_PROOF)

    if set(failures) & set(REACHED):
        status, code = "failed", 1
    elif failures:
        status, code = "cannot-be-checked", 5
    else:
        # The worse of the two readings: a verdict that got better since the receipt is not proof, so it cannot
        # turn the gate's exit into a pass the review did not record.
        status, code = "matches", EXIT_CODES[worst([str(report["verdict"]), was_bundle])]
    return {
        "status": status,
        "exitCode": code,
        "failures": failures,
        "receipt": {
            "payloadDigest": doc["integrity"].get("payloadDigest"),
            "toolVersion": version,
            "reviewed": "the fixed manifests (--fix)" if fixed is not None else "the manifests given",
        },
        "manifests": {
            "specDigestReceipt": reviewed.get("specDigest"),
            "specDigestNow": now_spec,
            "inputDigestReceipt": reviewed.get("inputDigest"),
            "inputDigestNow": report["inputDigest"],
            "changed": spec_moved,
            "workloads": moved[:LISTED],
            "workloadsWithheld": max(0, len(moved) - LISTED),
            "otherObjects": others[:LISTED],
            "otherObjectsWithheld": max(0, len(others) - LISTED),
        },
        "verdicts": {
            "bundleWas": was_bundle,
            "bundleNow": report["verdict"],
            "bundleWorse": bundle_worse,
            "worse": worse[:LISTED],
            "worseWithheld": max(0, len(worse) - LISTED),
            "better": better[:LISTED],
            "betterWithheld": max(0, len(better) - LISTED),
            "betterIsNotProof": BETTER_IS_NOT_PROOF,
        },
        "evidence": {"bound": len(bound), "problems": evidence_problems[:LISTED]},
        "assumptions": {
            "receiptAccepted": sorted(str(a) for a in prof["accepted"]),
            "acceptedNow": sorted(accepted),
            "widened": widened,
            "boundaryWidened": boundary_widened,
        },
        "notes": notes,
    }


def lines(found: dict[str, Any] | None) -> list[str]:
    """The receipt check as text lines, after the report's own."""
    from kube_noob.blast_radius import flat

    if not found:
        return []
    word = {"matches": "matches", "failed": "FAILED", "cannot-be-checked": "CANNOT BE CHECKED"}[found["status"]]
    why = ", ".join(found["failures"]) or "nothing moved since the receipt"
    out = ["", f"receipt: {word} (exit {found['exitCode']}): {why}; reviewed {found['receipt']['reviewed']}"]
    m = found["manifests"]
    out.append(
        f"  manifests: {'CHANGED' if m['changed'] else 'unchanged'} (content digest {str(m['specDigestNow'])[:16]}, "
        f"receipt {str(m['specDigestReceipt'])[:16]})"
    )
    for w in m["workloads"]:
        tail = "; its verdict is WORSE" if w["worse"] else ""
        out.append(
            f"  workload '{flat(w['workload'])}' {w['change']}: {w['verdictWas'] or '-'} -> {w['verdictNow'] or '-'}"
            + tail
        )
    for o in m["otherObjects"][:10]:
        out.append(f"  object '{flat(o['object'])}' {o['change']}")
    more = m["workloadsWithheld"] + m["otherObjectsWithheld"] + max(0, len(m["otherObjects"]) - 10)
    if more:
        out.append(f"  and {more} more; --format json lists them")
    v = found["verdicts"]
    out.append(
        f"  verdict: the bundle was {v['bundleWas']} and is {v['bundleNow']}" + ("; WORSE" if v["bundleWorse"] else "")
    )
    for w in v["worse"]:
        out.append(f"  WORSE: '{flat(w['workload'])}' was {w['was']}, now {w['now']}")
    for w in v["better"]:
        out.append(f"  better, not proof: '{flat(w['workload'])}' was {w['was']}, now {w['now']}")
    e = found["evidence"]
    out.append(f"  evidence: {e['bound']} file(s) bound, {len(e['problems'])} missing or changed")
    for p in e["problems"]:
        out.append(f"  evidence '{flat(p['which'])}': {flat(p['why'])}")
    a = found["assumptions"]
    wider = [*a["widened"], *a["boundaryWidened"]]
    if wider:
        out.append(f"  assumptions: WIDENED by {', '.join(flat(x) for x in wider)}")
    else:
        out.append("  assumptions: none accepted beyond the receipt's")
    out += [f"  note: {flat(n)}" for n in found["notes"]]
    return out


__all__ = ["COMMAND", "FAILURES", "KIND", "accept", "build", "check", "lines", "objects"]
