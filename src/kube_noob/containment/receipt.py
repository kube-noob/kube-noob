"""A containment receipt, and the gate that reads it (G517): `posture contain --receipt` and `--verify-receipt`.

Change control asks one question of a workload that was reviewed: is what is deployed still what was reviewed, and
is its verdict no worse than the one the review recorded? `posture contain --receipt FILE` writes the answer's
baseline as a `kube-noob.receipt/1` document -- the receipt format `audit --receipt` and `gate --receipt` write, with
``command: "posture contain"`` -- binding the manifests (their digest as read, one digest per object with what the API
server writes about it left out, and one per object over the status fields the readers read), the profile and the
assumptions it accepts, every evidence file's path and SHA-256 and the flags that named it, the canary's nonce and
what it witnessed, the `kube-noob collect` marker, the report's own digest, the verdict per workload with each
objective's state, and, after `--fix`, the fixed manifests' digests, their verdict re-read with the same evidence and
the remediation section's counts.

`posture contain --verify-receipt FILE -f MANIFESTS` re-runs the assessment and holds it to the receipt. It fails
with exit 1, a reached answer, on:

- **manifests-changed**: an object's content is not the reviewed one (the fixed manifests when the receipt was
  written with ``--fix``), naming each workload whose object changed, appeared or went, and whether its verdict got
  worse;
- **status-changed**: a status field a reader reads (a Pod's image digests, addresses, phase or UID, a Node's
  addresses, a controller's replica counts) is not the one reviewed;
- **verdict-worse**: a workload, or the bundle, reads worse now than the receipt records;
- **assumptions-widened**: the profile accepts an assumption, or declares a boundary entry, the receipt's did not;
- **profile-changed**: the profile names another CNI;

and with exit 5, evidence the check could not get, on:

- **evidence-changed**: an evidence file the receipt binds is missing, or its SHA-256 differs on disk or as read;
- **evidence-not-read**: a bound evidence file this run did not read, an evidence flag the review gave and this run
  does not, or an ignore pattern the review did not have;
- **evidence-window-changed**: another ``--collected-at``, ``--canary`` or `kube-noob collect` run.

A verdict that got BETTER is listed and never counted for anything: evidence can only take a verdict away, so a
better reading is a question for a new review and a new receipt, not proof that the old one was too strict. When
nothing failed, the exit code is the worse of this run's verdict and the receipt's, so a better reading cannot turn
the gate into a pass the review did not record.

A receipt that cannot be read, is of another schema, schema version or command, whose payload does not match its
digest, whose integrity or envelope block is not the one this kube-noob writes, or that is not consistent with itself
(no workload, a verdict for other workloads than it binds, evidence named and not bound) is refused (exit 4) before
anything is assessed; a receipt that is not there is exit 2.

Deterministic: the receipt is written without the clock (``receipt.build(clock=False)``) and with paths as given, so
the same inputs give the same bytes in any checkout. The only times in it are those the input supplied.

Integrity, not authenticity, as every receipt: SHA-256, no signature. Anybody who can run kube-noob can write a
receipt for the manifests they hold, and recompute the digest of one they edited. ``--expect-digest`` holds a receipt
to a digest kept outside it (a CI variable, a reviewed commit message), which is what stops a recomputed forgery.
"""

from __future__ import annotations

import copy
import functools
import hashlib
from pathlib import Path
from typing import Any

from kube_noob import receipt as rc
from kube_noob.containment.model import EXIT_CODES, STATES, worst

COMMAND = "posture contain"
VERIFY_WITH = "kube-noob posture contain --verify-receipt"
#: ``payload.scope.kind``: which question a ``posture contain`` receipt answers, so a later shape is refused by name.
KIND = "kube-noob/containment-receipt v1"
#: Failures that are a reached answer (exit 1), then those that are evidence the check could not get (exit 5).
REACHED = ("manifests-changed", "status-changed", "verdict-worse", "assumptions-widened", "profile-changed")
UNCHECKED = ("evidence-changed", "evidence-not-read", "evidence-window-changed")
FAILURES = REACHED + UNCHECKED
#: What the API server writes about an object, left out of its content digest: a re-export of an unchanged
#: workload must not read as a changed one. ``status`` goes too, and the part of it a reader reads is bound apart.
SERVER_WRITTEN = ("resourceVersion", "uid", "generation", "creationTimestamp", "managedFields", "selfLink")
SERVER_ANNOTATIONS = ("kubectl.kubernetes.io/last-applied-configuration", "deployment.kubernetes.io/revision")
#: Every status field a containment reader reads (runtime.running, runtime.drifted, runtime._pod_addresses,
#: assess._pod_by_address, assess._arches, network's Node addresses and kubelet port, canary._desired and
#: canary.placement), bound by its own digest so a moved image digest or address is never "unchanged" (rt23 H1).
READ_STATUS = ("phase", "podIP", "podIPs", "hostIP", "hostIPs", "addresses", "daemonEndpoints")
READ_COUNTS = ("replicas", "desiredNumberScheduled", "active")
CONTAINER_STATUSES = ("initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses")
CONTAINER_FIELDS = ("name", "imageID", "user")
#: Evidence settings a verification must give at least as the review did; dropping one reads less (rt23 H2).
EVIDENCE_FLAGS = {
    "evidence": "--evidence",
    "auditLog": "--audit-log",
    "sensorEvents": "--sensor-events",
    "cloudEvents": "--cloud-events",
    "imageLayouts": "--image-layout",
    "cloudClusters": "--cloud-cluster",
}
LISTED = 50
BETTER_IS_NOT_PROOF = (
    "a verdict that is better than the receipt records is listed and counts for nothing: evidence can only take a "
    "verdict away, so a better reading needs a new review and a new receipt"
)
NOT_BOUND = {
    "image-layout": "an --image-layout directory is read but not bound: a layout is a directory of blobs, and the "
    "image's digest is what the manifests pin",
}


CODE_COVERS = (
    "every file of the kube-noob package that ran, by its path inside the package and its SHA-256 (compiled caches "
    "left out): the readers and decision tables that decided, which a version string alone does not pin"
)


def digest_tree(root: Path) -> dict[str, Any]:
    """The digest of every file under ``root`` but compiled caches, by its path relative to ``root`` (G553): the same
    code installed anywhere gives the same digest, and one byte of one file moves it."""
    h = hashlib.sha256()
    files = sorted(
        f for f in root.rglob("*") if f.is_file() and "__pycache__" not in f.parts and f.suffix not in {".pyc", ".pyo"}
    )
    for f in files:
        h.update(f"{f.relative_to(root).as_posix()}\0{hashlib.sha256(f.read_bytes()).hexdigest()}\n".encode())
    return {"sha256": h.hexdigest(), "files": len(files), "covers": CODE_COVERS}


@functools.cache
def _installed() -> dict[str, Any]:
    import kube_noob

    return digest_tree(Path(kube_noob.__file__).resolve().parent)


def code_digest() -> dict[str, Any] | None:
    """The digest of the kube-noob that is running (G553), computed once per process."""
    return dict(_installed())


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
        # Never a digest of a Secret's values -- a SHA-256 of a short password is a password to anybody who guesses
        # -- but its key names are bound, so a key added or removed is a changed object (rt23 M2).
        for key in ("data", "stringData"):
            if key in out:
                value = out[key]
                out[key] = sorted(str(k) for k in value) if isinstance(value, dict) else "(not a mapping)"
    return out


def _read_state(obj: dict[str, Any]) -> dict[str, Any]:
    """The status fields a containment reader reads, and a Pod's UID; empty when the object carries none."""
    out: dict[str, Any] = {}
    status = obj.get("status")
    if isinstance(status, dict):
        for key in READ_STATUS + READ_COUNTS:
            if key in status:
                out[f"status.{key}"] = status[key]
        info = status.get("nodeInfo")
        if isinstance(info, dict) and "architecture" in info:
            out["status.nodeInfo.architecture"] = info["architecture"]
        for key in CONTAINER_STATUSES:
            if key in status:
                entries = status[key] if isinstance(status[key], list) else [status[key]]
                out[f"status.{key}"] = [
                    {f: c[f] for f in CONTAINER_FIELDS if f in c} if isinstance(c, dict) else c for c in entries
                ]
    elif status is not None:
        out["status"] = status  # a status no reader can read is bound as it is, never dropped
    meta = obj.get("metadata")
    if obj.get("kind") == "Pod" and isinstance(meta, dict) and "uid" in meta:
        out["metadata.uid"] = meta["uid"]
    return out


def read(text: str) -> dict[str, Any]:
    """Every document's content digest and read-state digest, keyed by Kind/namespace/name (``#2`` for a second of
    one name), and how many Secrets the input holds."""
    from kube_noob import attack_paths as ap
    from kube_noob.yamlio import load_documents

    found: dict[str, str] = {}
    states: dict[str, str] = {}
    secrets = 0
    for n, doc in enumerate(load_documents(text), start=1):
        data = doc.data
        if data is None:
            continue
        key = ap.object_ref(data) if isinstance(data, dict) else f"(document {n}, not an object)"
        unique, i = key, 2
        while unique in found:
            unique, i = f"{key}#{i}", i + 1
        if isinstance(data, dict):
            found[unique] = rc.digest_of(_normalised(data))
            state = _read_state(data)
            if state:
                states[unique] = rc.digest_of(state)
            secrets += data.get("kind") == "Secret"
        else:
            found[unique] = rc.digest_of(data)
    return {"objects": dict(sorted(found.items())), "states": dict(sorted(states.items())), "secrets": secrets}


def objects(text: str) -> dict[str, str]:
    """Every document's content digest, keyed by Kind/namespace/name."""
    out: dict[str, str] = read(text)["objects"]
    return out


def manifests(text: str, report: dict[str, Any]) -> dict[str, Any]:
    found = read(text)
    return {
        "inputDigest": report["inputDigest"],
        "specDigest": rc.digest_of(found["objects"]),
        "objects": found["objects"],
        "stateDigest": rc.digest_of(found["states"]),
        "states": found["states"],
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


def _flagged(settings: dict[str, Any]) -> int:
    """How many evidence files the settings name by their own flag: each is an input of its own."""
    files = sum(len(settings.get(k) or []) for k in ("auditLog", "sensorEvents", "cloudEvents"))
    return files + int(bool(settings.get("auditPolicy")))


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
    if not report["workloads"] or (fixed and not fixed[1]["workloads"]):
        raise rc.ReceiptError("no workload in the manifests: a containment receipt binds the workloads it reviewed")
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
        "code": code_digest(),
        "notBound": [NOT_BOUND["image-layout"]] if settings.get("imageLayouts") else [],
    }
    verdict = {
        "input": verdict_of(report),
        "fixed": verdict_of(fixed[1]) if fixed else None,
        "exitCode": report["exitCode"],
    }
    # Paths as given, never resolved: an absolute path in the payload made the same review a different document in
    # every checkout (rt23 L1).
    bound = [{k: v for k, v in i.items() if k != "resolvedPath"} for i in inputs]
    return rc.build(
        command=COMMAND,
        inputs=bound,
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
        verify_with=VERIFY_WITH,
    )


# --- verifying -----------------------------------------------------------------------------------------------------


def _refuse(why: str) -> rc.ReceiptError:
    return rc.ReceiptError(f"not a containment receipt this kube-noob reads: {why}")


def _workload_set(section: Any, where: str) -> set[str]:
    if not isinstance(section, dict) or not isinstance(section.get("workloads"), list):
        raise _refuse(f"{where} has no workloads list")
    return {str(w.get("workload")) if isinstance(w, dict) else "" for w in section["workloads"]}


def accept(doc: dict[str, Any], expect_digest: str | None = None) -> None:
    """Refuse, before anything is assessed, a document `receipt.load` read that is not a containment receipt this
    kube-noob wrote: every block that is not covered by the payload digest is held to its fixed text (rt23 M3), and
    the payload to itself (rt23 M4)."""
    integrity, envelope, payload = doc.get("integrity"), doc.get("envelope"), doc["payload"]
    if expect_digest is not None and (integrity or {}).get("payloadDigest") != expect_digest:
        raise _refuse(
            f"its payloadDigest is {(integrity or {}).get('payloadDigest')!r} and --expect-digest is {expect_digest!r}"
        )
    if set(doc) != {"schema", "integrity", "envelope", "payload"}:
        raise _refuse(f"it holds the blocks {sorted(doc)}, not schema, integrity, envelope and payload")
    if payload.get("command") != COMMAND:
        raise _refuse(f"it is a receipt of `{payload.get('command')}`, not of `{COMMAND}`")
    if payload.get("schemaVersion") != rc.SCHEMA_VERSION:
        raise _refuse(f"schemaVersion {payload.get('schemaVersion')!r} is not {rc.SCHEMA_VERSION}")
    expected_integrity = {
        "algorithm": rc.ALGORITHM,
        "payloadDigest": (integrity or {}).get("payloadDigest"),
        "signed": False,
        "proves": rc.PROVES,
        "statement": rc.INTEGRITY_STATEMENT,
        "verifyWith": VERIFY_WITH,
    }
    # Compared as the bytes kube-noob writes, not by ==: `"signed": 0` is equal to False in Python and is not the
    # block kube-noob writes (G521 rt27 L1).
    if rc.canonical(integrity) != rc.canonical(expected_integrity):
        moved = sorted(
            k
            for k in set(expected_integrity) | set(integrity or {})
            if rc.canonical((integrity or {}).get(k)) != rc.canonical(expected_integrity.get(k))
        )
        raise _refuse(
            f"its integrity block is not the one kube-noob writes ({', '.join(moved)}); it is not covered by the digest"
        )
    expected_envelope = {
        "takenAt": None,
        "durationMs": None,
        "host": None,
        "runner": None,
        "notIncluded": rc.ENVELOPE_NOT_INCLUDED,
        "takenAtNotRecorded": rc.NO_CLOCK,
    }
    if rc.canonical(envelope) != rc.canonical(expected_envelope):
        moved = sorted(
            k
            for k in set(expected_envelope) | set(envelope or {})
            if rc.canonical((envelope or {}).get(k)) != rc.canonical(expected_envelope.get(k))
        )
        raise _refuse(f"its envelope is not the one a containment receipt carries ({', '.join(moved)})")
    scope, recorded, settings = payload.get("scope"), payload.get("verdict"), payload.get("settings")
    if not isinstance(scope, dict) or scope.get("kind") != KIND or not isinstance(recorded, dict):
        raise _refuse(f"payload.scope.kind is not {KIND!r}")
    if not isinstance(settings, dict):
        raise _refuse("payload.settings is not a mapping")
    for name, section, verdict in (
        ("manifests", scope.get("manifests"), recorded.get("input")),
        ("fixed", scope.get("fixed"), recorded.get("fixed")),
    ):
        if name == "fixed" and section is None and verdict is None:
            continue
        if not isinstance(section, dict) or not isinstance(section.get("workloads"), list):
            raise _refuse(f"scope.{name} binds no workloads list")
        bound = {str(w) for w in section["workloads"]}
        if not bound:
            raise _refuse(f"scope.{name} binds no workload: there is nothing it could hold a deployment to")
        if _workload_set(verdict, f"verdict.{'input' if name == 'manifests' else 'fixed'}") != bound:
            raise _refuse(f"the verdict is for other workloads than scope.{name} binds")
    inputs = payload.get("inputs")
    if not isinstance(inputs, list) or not [i for i in inputs if isinstance(i, dict) and i.get("role") == "manifest"]:
        raise _refuse("it binds no manifest")
    held = len([i for i in inputs if isinstance(i, dict) and str(i.get("role", "")).startswith("evidence")])
    ev = scope.get("evidence")
    named = _flagged(settings) + (int(ev.get("files") or 0) if isinstance(ev, dict) else 0)
    if held != named:
        raise _refuse(f"its settings and evidence section name {named} evidence file(s) and it binds {held}")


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


def _moved(then: dict[str, str], now: dict[str, str]) -> dict[str, str]:
    """Key -> changed, added or removed, for every key whose digest is not the receipt's."""
    out = {k: "changed" for k in set(then) & set(now) if then[k] != now[k]}
    out |= dict.fromkeys(set(now) - set(then), "added")
    out |= dict.fromkeys(set(then) - set(now), "removed")
    return out


def _listed(values: Any) -> list[str]:
    if values is None:
        return []
    return [str(v) for v in values] if isinstance(values, list) else [str(values)]


def _settings_moved(then: dict[str, Any], now: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(evidence the review read and this run does not ask for, a window that is not the review's)."""
    less: list[str] = []
    for key, flag in EVIDENCE_FLAGS.items():
        for value in sorted(set(_listed(then.get(key))) - set(_listed(now.get(key)))):
            less.append(f"{flag} {value} was given at review and is not given now")
    if then.get("auditPolicy") and then.get("auditPolicy") != now.get("auditPolicy"):
        less.append(f"--audit-policy {then.get('auditPolicy')} was given at review and is not given now")
    for glob in sorted(set(_listed(now.get("evidenceIgnore"))) - set(_listed(then.get("evidenceIgnore")))):
        less.append(f"--evidence-ignore {glob} ignores what the review read")
    window = [
        f"{flag} is {now.get(key)!r} and the receipt's is {then.get(key)!r}"
        for key, flag in (("collectedAt", "--collected-at"), ("canary", "--canary"))
        if then.get(key) != now.get(key)
    ]
    return less, window


def check(
    doc: dict[str, Any],
    *,
    report: dict[str, Any],
    given: str,
    accepted: list[str],
    boundary: list[str],
    cni: str | None,
    profile_sha256: str | None,
    read_evidence: list[dict[str, Any]],
    settings: dict[str, Any],
    collection: dict[str, Any] | None,
) -> dict[str, Any]:
    """The report's ``receiptCheck``: what moved since the receipt, which failure each is, and the exit code.

    ``read_evidence``: the evidence files this run read, by path as given and SHA-256 of what was read; ``settings``
    and ``collection``: this run's, as ``build`` records them."""
    accept(doc)
    payload = doc["payload"]
    scope, recorded = payload["scope"], payload["verdict"]
    fixed = scope.get("fixed")
    reviewed = fixed if fixed is not None else scope.get("manifests")
    was_section = recorded.get("fixed") if fixed is not None else recorded.get("input")
    if not isinstance(reviewed, dict) or not isinstance(reviewed.get("objects"), dict):
        raise _refuse("the reviewed manifests carry no object digests")
    if not isinstance(reviewed.get("states"), dict):
        raise _refuse("the reviewed manifests carry no read-state digests")
    was_bundle, was = _states(was_section, "verdict.fixed" if fixed is not None else "verdict.input")
    prof = scope.get("profile")
    if not isinstance(prof, dict) or not isinstance(prof.get("accepted"), list):
        raise _refuse("scope.profile.accepted is not a list")

    found = read(given)
    now_spec, now_state = rc.digest_of(found["objects"]), rc.digest_of(found["states"])
    spec_moved_by = _moved({str(k): str(v) for k, v in reviewed["objects"].items()}, found["objects"])
    state_moved_by = _moved({str(k): str(v) for k, v in reviewed["states"].items()}, found["states"])
    now = {str(w["workload"]): str(w["verdict"]) for w in report["workloads"]}

    moved: list[dict[str, Any]] = []
    for ref in sorted(set(was) | set(now)):
        if ref in spec_moved_by:
            change = spec_moved_by[ref]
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
    others = [{"object": k, "change": c} for k, c in sorted(spec_moved_by.items()) if k not in named]
    states_moved = [{"object": k, "change": c} for k, c in sorted(state_moved_by.items())]
    spec_moved = now_spec != reviewed.get("specDigest")
    state_moved = now_state != reviewed.get("stateDigest")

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

    # Evidence, on disk and as this run read it: a file on disk nobody read is not evidence (rt23 H2).
    bound = [i for i in payload.get("inputs") or [] if str(i.get("role", "")).startswith("evidence")]
    problems = rc.check_inputs({"inputs": bound})
    as_read = {str(e["path"]): str(e.get("sha256")) for e in read_evidence}
    not_read: list[dict[str, str]] = []
    for entry in bound:
        path, sha = str(entry.get("path")), str(entry.get("sha256"))
        if path not in as_read:
            not_read.append({"which": path, "why": "bound by the receipt and not read by this run"})
        elif as_read[path] != sha and not [p for p in problems if p["which"] == path]:
            problems.append(
                {"what": "input", "which": path, "why": f"read as {as_read[path]}, the receipt binds {sha}"}
            )
    then_settings = payload.get("settings") or {}
    less, window = _settings_moved(then_settings, settings)
    not_read += [{"which": "settings", "why": why} for why in less]
    if scope.get("collection") != collection:
        window.append("the `kube-noob collect` run the input comes from is not the receipt's")

    widened = sorted(set(accepted) - {str(a) for a in prof["accepted"]})
    boundary_widened = sorted(set(boundary) - {str(b) for b in prof.get("boundary") or []})
    cni_moved = cni != prof.get("cni")

    failures: list[str] = []
    for name, hit in (
        ("manifests-changed", spec_moved),
        ("status-changed", state_moved),
        ("verdict-worse", bool(worse) or bundle_worse),
        ("assumptions-widened", bool(widened or boundary_widened)),
        ("profile-changed", cni_moved),
        ("evidence-changed", bool(problems)),
        ("evidence-not-read", bool(not_read)),
        ("evidence-window-changed", bool(window)),
    ):
        if hit:
            failures.append(name)

    notes: list[str] = []
    version = str((payload.get("tool") or {}).get("version") or "")
    from kube_noob import __version__

    if version != __version__:
        notes.append(
            f"the receipt was written by kube-noob {version or '(unstated)'} and this is {__version__}: a verdict "
            "that reads worse may be the newer readers, and is still a failure"
        )
    # G553: the version string does not pin the code; its digest does.
    code_then = str((scope.get("code") or {}).get("sha256") or "")
    now_code = code_digest()
    code_now = str((now_code or {}).get("sha256") or "")
    if not code_then:
        notes.append(
            "the receipt binds no code digest (written before kube-noob bound one): which readers and decision "
            "tables decided it is known only by its version string"
        )
    elif code_then != code_now:
        notes.append(
            f"the receipt was decided by other code than this run's (digest {code_then[:12]}, this run "
            f"{code_now[:12] or '(not computed)'}), whatever the version says: readers or decision tables differ, "
            "so a verdict that moved may be the code, and one that did not is still this code's reading"
        )
    if not spec_moved and not state_moved and report["inputDigest"] != reviewed.get("inputDigest"):
        secret = ", or a Secret's values, which a receipt never binds" if found["secrets"] else ""
        notes.append(
            "the manifests' bytes differ from the reviewed ones and nothing the receipt binds does: what changed is "
            "a status field no reader reads, what the API server writes, the layout or the order" + secret
        )
    if prof.get("sha256") != profile_sha256 and not (widened or boundary_widened or cni_moved):
        notes.append("the profile's bytes differ from the reviewed profile's and it accepts the same")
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
            "codeDigest": code_then,
            "codeDigestNow": code_now,
            "reviewed": "the fixed manifests (--fix)" if fixed is not None else "the manifests given",
        },
        "manifests": {
            "specDigestReceipt": reviewed.get("specDigest"),
            "specDigestNow": now_spec,
            "stateDigestReceipt": reviewed.get("stateDigest"),
            "stateDigestNow": now_state,
            "inputDigestReceipt": reviewed.get("inputDigest"),
            "inputDigestNow": report["inputDigest"],
            "changed": spec_moved,
            "statusChanged": state_moved,
            "workloads": moved[:LISTED],
            "workloadsWithheld": max(0, len(moved) - LISTED),
            "otherObjects": others[:LISTED],
            "otherObjectsWithheld": max(0, len(others) - LISTED),
            "statuses": states_moved[:LISTED],
            "statusesWithheld": max(0, len(states_moved) - LISTED),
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
        "evidence": {
            "bound": len(bound),
            "read": len(as_read),
            "problems": problems[:LISTED],
            "notRead": not_read[:LISTED],
            "window": window,
        },
        "assumptions": {
            "receiptAccepted": sorted(str(a) for a in prof["accepted"]),
            "acceptedNow": sorted(accepted),
            "widened": widened,
            "boundaryWidened": boundary_widened,
            "cniReceipt": prof.get("cni"),
            "cniNow": cni,
        },
        "notes": notes,
    }


def headline(found: dict[str, Any]) -> str:
    """The gate's outcome in one line: the first line of the text view when a receipt was checked (rt23 H3)."""
    word = {"matches": "matches", "failed": "FAILED", "cannot-be-checked": "CANNOT BE CHECKED"}[found["status"]]
    why = ", ".join(found["failures"]) or "nothing moved since the receipt"
    # The same check, read from an attestation's receipt, says which document it held the run to (G521).
    noun = "attestation" if "attestation" in found else "receipt"
    return f"{noun}: {word} (exit {found['exitCode']}): {why}; reviewed {found['receipt']['reviewed']}"


def lines(found: dict[str, Any] | None) -> list[str]:
    """The receipt check as text lines, before the report's own."""
    from kube_noob.blast_radius import flat

    if not found:
        return []
    from kube_noob.containment import attestation

    out = [headline(found), *attestation.lines(found)]
    m = found["manifests"]
    out.append(
        f"  manifests: {'CHANGED' if m['changed'] else 'unchanged'} (content digest {str(m['specDigestNow'])[:16]}, "
        f"receipt {str(m['specDigestReceipt'])[:16]}); status read: "
        f"{'CHANGED' if m['statusChanged'] else 'unchanged'}"
    )
    for w in m["workloads"]:
        tail = "; its verdict is WORSE" if w["worse"] else ""
        out.append(
            f"  workload '{flat(w['workload'])}' {w['change']}: {w['verdictWas'] or '-'} -> {w['verdictNow'] or '-'}"
            + tail
        )
    for o in m["otherObjects"][:10]:
        out.append(f"  object '{flat(o['object'])}' {o['change']}")
    for o in m["statuses"][:10]:
        out.append(f"  status of '{flat(o['object'])}' {o['change']}")
    more = m["workloadsWithheld"] + m["otherObjectsWithheld"] + max(0, len(m["otherObjects"]) - 10)
    more += m["statusesWithheld"] + max(0, len(m["statuses"]) - 10)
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
    out.append(
        f"  evidence: {e['bound']} file(s) bound, {e['read']} read, {len(e['problems'])} missing or changed, "
        f"{len(e['notRead'])} not read"
    )
    for p in e["problems"]:
        out.append(f"  evidence '{flat(p['which'])}': {flat(p['why'])}")
    for p in e["notRead"]:
        out.append(f"  not read: '{flat(p['which'])}': {flat(p['why'])}")
    for w in e["window"]:
        out.append(f"  window: {flat(w)}")
    a = found["assumptions"]
    wider = [*a["widened"], *a["boundaryWidened"]]
    if wider:
        out.append(f"  assumptions: WIDENED by {', '.join(flat(x) for x in wider)}")
    else:
        out.append("  assumptions: none accepted beyond the receipt's")
    if a["cniNow"] != a["cniReceipt"]:
        out.append(f"  profile: CNI {flat(a['cniNow'])}, the receipt's {flat(a['cniReceipt'])}")
    out += [f"  note: {flat(n)}" for n in found["notes"]]
    return out


__all__ = ["COMMAND", "FAILURES", "KIND", "accept", "build", "check", "headline", "lines", "objects", "read"]
