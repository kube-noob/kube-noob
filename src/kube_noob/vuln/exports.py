"""``vuln scan`` in the two formats that other tools take in (G709): SARIF 2.1.0 and CycloneDX 1.6.

Both keep what the scan could not determine. A code-scanning page or a store of SBOMs that shows an image without
findings must not read as clean when half of it was never looked at, so each gap is a result of its own in SARIF, and
an entry of its own in CycloneDX.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from kube_noob.sanitize import one_line

Obj = dict[str, Any]
OPEN = "KN-SCAN-NOT-DETERMINED"
#: For what is under --fail-on. What is over it is an error.
_LEVEL = {"critical": "warning", "high": "warning", "medium": "warning", "low": "note", "negligible": "note"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "negligible": "1.0"}
_CDX = {"critical", "high", "medium", "low"}
#: How a purl names what holds the advisory, for the link of one that is no CVE.
_LINK = {"CVE-": "https://nvd.nist.gov/vuln/detail/", "GHSA-": "https://github.com/advisories/"}


def _link(ident: str) -> str:
    return next((base + ident for start, base in _LINK.items() if ident.startswith(start)), "") or (
        f"https://osv.dev/vulnerability/{ident}"
    )


def _where(result: Any, row: Any) -> str:
    """A file of the image, or its package records: code scanning asks for a place for each result."""
    if row.paths:
        return str(row.paths[0]).lstrip("/")
    return {"deb": "var/lib/dpkg/status", "apk": "lib/apk/db/installed", "rpm": "var/lib/rpm"}.get(row.kind, "image")


def sarif(results: Sequence[Any], version: str, fail_on: str = "high") -> Obj:
    """One run for each platform's image. Whoever takes it in decides by ``level``, so that agrees with the exit code:
    an error is what makes the scan exit 1 at ``fail_on``, or 5 for what was not determined. An error is never in the
    file of a scan that exits 0 (G520)."""
    from kube_noob.gate import EVIDENCE_GAP, INFO_URI, SARIF_SCHEMA
    from kube_noob.vuln.scan import over

    runs = []
    for r in results:
        rules: dict[str, Obj] = {}
        rows: list[Obj] = []
        for h in r.hits:
            level = "error" if over(h, fail_on) else "note" if h.headers else _LEVEL.get(h.severity, "warning")
            props: Obj = {"tags": ["security", "vulnerability", h.row.kind]}
            if h.score or h.severity in _SCORE:
                props["security-severity"] = f"{h.score:.1f}" if h.score else _SCORE[h.severity]
            rules.setdefault(
                h.id,
                {
                    "id": h.id,
                    "shortDescription": {"text": one_line(h.advisories[0].title)[:200] or h.id},
                    "helpUri": _link(h.id),
                    "properties": props,
                },
            )
            fix = f"fixed in {h.fix}" if h.fix else "no fix is known"
            rated = f"; {h.severity} by {h.rated}" if h.rated else "; nobody has rated it" * (h.severity == "unknown")
            used = "; used in attacks" if h.exploited else ""
            place = _where(r, h.row)
            rows.append(
                {
                    "ruleId": h.id,
                    "level": level,
                    "message": {"text": one_line(f"{h.row.name} {h.row.version}: {h.id}, {fix}{used}{rated}")},
                    "locations": [_place(r, place)],
                    "partialFingerprints": {"package/v1": _sum(h.id, h.row.kind, h.row.name, place)},
                    "properties": {
                        "package": h.row.purl or h.row.name, "installed": h.row.version, "fixedIn": h.fix or None,
                        "layer": h.row.layer, "severity": h.severity, "exploited": h.exploited,
                    },
                }
            )  # fmt: skip
        if r.gaps:
            rules[OPEN] = {
                "id": OPEN,
                "shortDescription": {"text": "The scan could not look at a part of the image, or not judge it"},
                "helpUri": f"{INFO_URI}/blob/main/docs/limits.md",
                "properties": {"tags": ["security", "coverage"]},
            }
        for gap in r.gaps:
            rows.append(
                {
                    "ruleId": OPEN,
                    "level": "error",
                    "message": {"text": one_line(f"not determined: {gap}")},
                    "locations": [_place(r, "image")],
                    "partialFingerprints": {"gap/v1": _sum(re.sub(r"\d+", "#", gap))},
                    "properties": {"classification": EVIDENCE_GAP},
                }
            )
        name = f"vuln-scan/{r.image.fs.platform or 'image'}/"
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": "kube-noob", "version": version, "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": name},
                "results": rows,
                "columnKind": "unicodeCodePoints",
                "properties": {"image": r.image.label, "digest": r.image.fs.manifest, "notDetermined": len(r.gaps)},
            }
        )  # fmt: skip
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def _place(result: Any, path: str) -> Obj:
    uri = re.sub(r"[^\w./+@=-]", lambda m: "".join(f"%{b:02X}" for b in m[0].encode("utf-8", "replace")), path)
    return {
        "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}},
        "logicalLocations": [{"name": one_line(result.image.label), "kind": "module"}],
    }


def _sum(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def cyclonedx(result: Any, version: str, made: datetime) -> Obj:
    """The packages of one image and what is known against them."""
    refs: dict[int, str] = {}
    parts: list[Obj] = []
    used: set[str] = set()
    for row in result.image.rows:
        ref = row.purl or f"{row.kind}/{row.name}@{row.version}"
        if ref in used:  # the same package twice in the image is two, and a reference names one
            ref = f"{ref}#{_sum(ref, *row.paths)[:12]}"
        n = 2
        while ref in used:
            ref, n = f"{ref}-{n}", n + 1
        used.add(ref)
        refs[id(row)] = ref
        part: Obj = {"type": "library", "bom-ref": ref, "name": row.name, "version": row.version}
        if row.purl:
            part["purl"] = row.purl
        if row.paths:
            part["evidence"] = {"occurrences": [{"location": f"/{p.lstrip('/')}"} for p in row.paths[:20]]}
        parts.append(part)
    holes: dict[str, Obj] = {}
    for h in result.hits:
        one = holes.setdefault(
            h.id,
            {
                "bom-ref": h.id,
                "id": h.id,
                "source": {"name": "OSV", "url": _link(h.id)},
                "references": [{"id": a.id, "source": {"name": "OSV", "url": _link(a.id)}}
                               for a in h.advisories if a.id != h.id],
                "ratings": [{"severity": h.severity if h.severity in _CDX else "unknown",
                             **({"score": h.score, "method": "CVSSv31"} if h.score else {})}],
                "description": one_line(h.advisories[0].title)[:500],
                "affects": [],
            },
        )  # fmt: skip
        one["affects"].append({"ref": refs[id(h.row)], "versions": [{"version": h.row.version, "status": "affected"}]})
        if h.fix:
            said = f"Update {h.row.name} to {h.fix}."
            if said not in one.get("recommendation", ""):
                one["recommendation"] = " ".join(x for x in (one.get("recommendation", ""), said) if x)
    for one in holes.values():
        if not one["references"]:
            del one["references"]
    digest = result.image.fs.manifest or ""
    about: Obj = {"type": "container", "bom-ref": "image", "name": result.image.label}
    if digest:
        about["version"] = digest
    out: Obj = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": made.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "kube-noob", "version": version}]},
            "component": about,
            "properties": [{"name": "kube-noob:notDetermined", "value": one_line(g)} for g in result.gaps],
        },
        "components": parts,
        "vulnerabilities": list(holes.values()),
        # Whether the list of packages is whole is a field of the format, and "unknown" is a value of it.
        "compositions": [{"aggregate": "incomplete" if result.gaps else "unknown", "assemblies": ["image"]}],
    }
    return out
