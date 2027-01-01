"""``kube-noob vuln verdict``: whether a change of image is allowed (the decision Trivy does not make).

Trivy and Grype match packages to holes. This does not. It reads one report they already wrote and answers a
different question: does this change put a hole on a path that can be reached, and was the look good enough to say
so? The answer is allow, deny, or not determined. An empty report is not determined. A tag is not a digest. A
vulnerability database with no age is not a fresh one. A file copied beside the package database was not measured.

What is refused is only what the reports prove, and only for this change:

- a high or critical hole, or one in the CISA KEV catalog, that this change introduces on a shown path (internet,
  the node network, or the cluster's own network);
- a secret the scanner named, with the value left out of the answer;
- a node that is already running a different image from the one the change names.

What does not refuse: a hole that is already running and whose reach was not widened; a medium or low hole that is
not known to be exploited; a hole that is not on a shown path. That last one is not a claim that the hole is
harmless. A Red Hat VEX statement drops a finding only for an RPM, a deb or an apk it actually covers. A language
package does not inherit it. An exception counts only when it names the CVE, the digest, an owner and a date that
is still ahead.

A proven refusal stands even when the look was incomplete. What is not proven does not become an allow: no digest,
the wrong digest, another platform, a database the offline lock says was fetched, a scanner that did not run, a
report that lists no package. Misconfiguration and license results are not imported.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from kube_noob import sanitize
from kube_noob.attack_paths import Reach
from kube_noob.errors import KubeNoobError
from kube_noob.vuln import rank as ranking
from kube_noob.vuln import reports
from kube_noob.vuln import vex as vexmod
from kube_noob.vuln.coverage import moment, of_report
from kube_noob.vuln.kev import Kev
from kube_noob.vuln.reports import Finding, ImageInfo, ScanReport, gating_severity
from kube_noob.yamlio import load_documents

_DIGEST = re.compile(r"(?:[A-Za-z0-9._:@/-]+@)?(sha256:[0-9a-f]{64})\Z")
_OS = frozenset({"rpm", "deb", "apk"})
_EXPOSURE = {"internet": 3.0, "node": 2.0, "internal": 1.0, "none": 0.5}
_SHOWN = frozenset({"internet", "node", "internal"})
_HIGH = frozenset({"critical", "high"})
_NOT_AFFECTED = frozenset({"known_not_affected", "not_affected", "not affected"})
_PROTECTED = frozenset(
    {
        "allow", "deny", "not-determined", "pass", "fail", "error", "high", "critical", "medium", "low",
        "unknown", "internet", "node", "internal", "none", "introduced", "pre-existing", "widened",
        "not-on-shown-path", "not-trusted", "excepted", "report", "reach-unknown",
    }
)  # fmt: skip
_CAVEAT = "Files copied beside the package database are not packages. They were not measured."
_LIMITS = [
    "It does not scan an image and it does not match a package to a hole. Trivy or Grype does that.",
    "An empty report is not an image with no hole. A tag is not a digest. A database with no age is not a fresh one.",
    "A hole that is not on a shown path is not decided. The answer does not say it is harmless.",
    "Red Hat VEX is applied to rpm, deb and apk only. A language package does not inherit a statement.",
    "Misconfiguration and license results from the scanner are not imported.",
    "The watch manifest compares image ids through the API. It does not scan, and it is not applied by this command.",
]
_SHOWN_FINDINGS = 50


class VerdictError(ValueError):
    """An input this command cannot decide from, before any verdict."""


@dataclass(frozen=True)
class Grant:
    cve: str
    digest: str
    owner: str
    expires: datetime
    reason: str = ""


@dataclass(frozen=True)
class SecretHit:
    rule: str
    category: str
    severity: str


@dataclass(frozen=True)
class Asked:
    expect_digest: str = ""
    running_digest: str = ""
    platform: str = ""
    exposure: str = ""
    blast: int | None = None
    baseline_exposure: str = ""
    db_built: datetime | None = None
    max_db_age: timedelta = timedelta(days=14)
    now: datetime | None = None
    offline: bool = False
    db_fetch_attempted: bool = False
    required_ecosystems: tuple[str, ...] = ()
    grants: tuple[Grant, ...] = ()
    secrets: tuple[SecretHit, ...] = ()
    reach: Mapping[str, Reach] | None = None
    kev: Kev | None = None
    #: The digest of the image that runs now, which the report given as the baseline has to be of.
    baseline_digest: str = ""
    #: What in the report is not as its scanner writes it.
    odd: tuple[str, ...] = ()


#: How old the KEV catalog may be: CISA adds to it every week.
_KEV_AGE = timedelta(days=30)


def parse_time(text: str, flag: str) -> datetime:
    found = _when(text)
    if found is None:
        raise VerdictError(f"{flag} is a time, such as 2026-12-20T00:00:00Z")
    return found


def parse_digest(text: str, flag: str) -> str:
    """``sha256:<64>`` or ``repo@sha256:<64>``. Anything else is a usage error, not a digest."""
    found = _DIGEST.fullmatch(text.strip())
    if not found:
        raise VerdictError(f"{flag} must be a sha256 digest")
    return found.group(1)


def _digests(image: ImageInfo) -> set[str]:
    found: set[str] = set()
    for text in (*image.digests, *image.names):  # An image id is the digest of its configuration, and names no image
        m = _DIGEST.search(text.strip())
        if m and m.group(1):
            found.add(m.group(1))
    return found


def _exposure_name(weight: float) -> str:
    if weight >= 3:
        return "internet"
    if weight >= 2:
        return "node"
    if weight >= 1:
        return "internal"
    return "none"


def _from_reach(image: ImageInfo, reach: Mapping[str, Reach]) -> tuple[str, int] | None:
    best: tuple[float, int] | None = None
    for held in reach.values():
        if not any(ranking.same_image(image, c) for c in held.images):
            continue
        exp = held.exposure
        weight = float(exp.weight) if exp is not None else 1.0
        caps = held.capabilities
        blast = int(caps[0].weight) if caps else 0
        if best is None or weight > best[0]:
            best = (weight, blast)
    if best is None:
        return None
    return _exposure_name(best[0]), best[1]


def _when(text: object) -> datetime | None:
    if isinstance(text, date):  # YAML reads a bare date as one
        text = text.isoformat() if not isinstance(text, datetime) else text.isoformat().replace("+00:00", "Z")
    if not isinstance(text, str):
        return None
    found = moment(text)
    if found is not None:
        return found
    if re.fullmatch(r"\d{4}-\d\d-\d\d", text.strip()):
        return moment(text.strip() + "T23:59:59Z")
    return None


def load_grants(text: str, where: str) -> tuple[Grant, ...]:
    """Exceptions from one YAML or JSON document. A row that cannot bind is refused here, not dropped later as an
    allow: the caller still has to pass a digest the report is bound to."""
    try:
        docs = load_documents(text)
    except KubeNoobError as exc:
        raise VerdictError(f"{where}: {exc}") from exc
    if len(docs) != 1:
        raise VerdictError(f"{where}: expected one document")
    raw = docs[0].data
    rows: object = raw.get("exceptions") if isinstance(raw, dict) else raw
    if not isinstance(rows, list):
        raise VerdictError(f"{where}: a list of exceptions, or a document with an exceptions list")
    if len(rows) > 1000:
        raise VerdictError(f"{where}: more than 1000 exceptions")
    out: list[Grant] = []
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise VerdictError(f"{where}: exception {i} is not a mapping")
        cve = str(row.get("cve") or "").strip().upper()
        owner = sanitize.visible(str(row.get("owner") or "").strip())[:80]
        reason = sanitize.visible(str(row.get("reason") or "").strip())[:200]
        try:
            digest = parse_digest(str(row.get("digest") or ""), f"{where} exception {i} digest")
        except VerdictError as exc:
            raise VerdictError(str(exc)) from exc
        expires = _when(row.get("expires"))
        if not reports._CVE.match(cve) or not owner or expires is None:
            raise VerdictError(f"{where}: exception {i} needs a CVE, a digest, an owner and an expiry")
        out.append(Grant(cve, digest, owner, expires, reason))
    return tuple(out)


def secret_hits(doc: object) -> tuple[tuple[SecretHit, ...], tuple[str, ...]]:
    """Secret findings a Trivy report names, without the matched text. The second tuple is the matched text, for
    the caller to withhold from the answer; it is not stored on the verdict."""
    if not isinstance(doc, dict):
        return (), ()
    hits: list[SecretHit] = []
    needles: list[str] = []
    results = doc.get("Results")
    for res in results if isinstance(results, list) else []:
        if not isinstance(res, dict):
            continue
        secrets = res.get("Secrets")
        for raw in secrets if isinstance(secrets, list) else []:
            if not isinstance(raw, dict) or len(hits) >= 1000:
                continue
            held = raw.get("Match")
            match = held if isinstance(held, str) else ""
            if len(match) >= 8:
                needles.append(match)
            rule = reports._s(raw.get("RuleID"), 80)
            category = reports._s(raw.get("Category"), 40)
            if match and match in rule:
                rule = ""
            if match and match in category:
                category = ""
            hits.append(SecretHit(rule or "secret", category, reports.severity(raw.get("Severity"))))
    return tuple(hits), tuple(needles)


def oddities(raw: str, doc: object) -> tuple[str, ...]:
    """What a report holds that its scanner does not write, or that says it did not look: no ground for an allow."""
    twice: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        made = dict(items)
        if len(made) != len(items):
            twice.append(next(k for i, (k, _) in enumerate(items) if any(k == x for x, _ in items[:i])))
        return made

    try:
        sanitize.loads_bounded(raw, sanitize.MAX_JSON_DEPTH_FILE, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        return ()
    out = [f"the report has the key {reports._s(twice[0], 60)} twice, and the two may differ"] if twice else []
    if not isinstance(doc, dict) or not isinstance(doc.get("Results"), list):
        return tuple(out)
    if doc.get("SchemaVersion") != 2:
        out.append("the report is of a version of Trivy's format that is not known here")
    if not doc.get("ArtifactType"):
        out.append("the report does not say what kind of thing was scanned")
    for res in doc["Results"]:
        if not isinstance(res, dict):
            out.append("a result of the report cannot be read")
            continue
        secrets = res.get("Secrets")
        if secrets is not None and not (isinstance(secrets, list) and all(isinstance(x, dict) for x in secrets)):
            out.append("a secret in the report cannot be read")
        if res.get("Class") == "lang-pkgs" and not res.get("Packages"):
            out.append(f"{reports._s(res.get('Target'), 80)}: the report names no package of it")
    return tuple(dict.fromkeys(out))


def _unlike(baseline: ScanReport, asked: Asked) -> str:
    """Why this report is not shown to be of what runs now, so that no hole can be called an old one by it."""
    if not asked.baseline_digest:
        return "--baseline-digest does not say which image runs now"
    scan = of_report("", baseline)
    if scan.other:
        return f"it is of {scan.other}, not a container image"
    if asked.baseline_digest not in _digests(baseline.image):
        return "it is not of the image that --baseline-digest names"
    return ""


def scrub(text: str, needles: Iterable[str]) -> str:
    """Drop a matched secret from text that was built without it. A short or ordinary word is not a secret: a
    scanner that writes ``deny`` into Match must not erase the verdict."""
    for needle in needles:
        if len(needle) < 12 or needle.lower() in _PROTECTED:
            continue
        if needle in text:
            text = text.replace(needle, "[withheld]")
    return text


def scrub_obj(obj: Any, needles: Iterable[str]) -> Any:
    held = tuple(needles)
    if isinstance(obj, str):
        return scrub(obj, held)
    if isinstance(obj, list):
        return [scrub_obj(x, held) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_obj(v, held) for k, v in obj.items()}
    return obj


def _vex_status(entry: object) -> str:
    if not isinstance(entry, dict):
        return ""
    return str(entry.get("status") or entry.get("state") or "").strip().lower().replace("-", "_")


def _os_not_affected(f: Finding) -> bool:
    return f.package.ecosystem in _OS and any(_vex_status(x) in _NOT_AFFECTED for x in f.vex)


def _change(cve: str, baseline: set[str] | None, exposure: str, baseline_exposure: str) -> str:
    if baseline is None or cve.upper() not in baseline:
        return "introduced"
    if exposure in _EXPOSURE and baseline_exposure in _EXPOSURE and _EXPOSURE[exposure] > _EXPOSURE[baseline_exposure]:
        return "widened"
    return "pre-existing"


def gate_unknown(f: Finding) -> bool:
    return f.severity not in ("critical", "high", "medium", "low", "negligible") and f.cvss is None


def _grant_for(cve: str, bound: set[str], grants: tuple[Grant, ...], now: datetime) -> Grant | None:
    if not bound:
        return None
    for g in grants:
        if g.cve == cve.upper() and g.digest in bound and g.expires > now:
            return g
    return None


def _placement(image: ImageInfo, asked: Asked) -> tuple[str, int | None, list[str]]:
    notes: list[str] = []
    if asked.reach is not None:
        found = _from_reach(image, asked.reach)
        if found is None:
            notes.append("no workload in the manifests runs this image")
            return "", asked.blast, notes
        exposure, blast = found
        if asked.exposure and asked.exposure != exposure:
            notes.append(f"--exposure {asked.exposure} was not used; the manifests say {exposure}")
        return exposure, asked.blast if asked.blast is not None else blast, notes
    return asked.exposure, asked.blast, notes


def unreadable(why: str) -> dict[str, Any]:
    """A scanner that did not produce a report. That is not determined, and it is not an allow."""
    return {
        "verdict": "not-determined",
        "headline": "not determined: the scanner output could not be read",
        "naiveGate": "error",
        "image": {},
        "boundDigests": [],
        "exposure": "unknown",
        "blast": None,
        "deny": [],
        "couldNotCheck": [why],
        "caveats": [_CAVEAT],
        "findings": [],
        "findingsTotal": 0,
        "secrets": [],
        "secretsTotal": 0,
        "notes": [],
        "limits": list(_LIMITS),
    }


def _naive(report: ScanReport, secrets: tuple[SecretHit, ...]) -> str:
    """What a gate of "no critical and no secret" says. An empty report passes it. That is the defect."""
    if secrets:
        return "fail"
    for f in report.findings:
        if gating_severity(f.severity, f.cvss, f.known_exploited) == "critical":
            return "fail"
    return "pass"


def decide(
    candidate: ScanReport,
    baseline: ScanReport | None,
    asked: Asked,
    *,
    vex: vexmod.VexIndex | None = None,
    products: tuple[str, ...] = (),
) -> dict[str, Any]:
    now = asked.now or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    scan = of_report("candidate", candidate)
    notes: list[str] = []
    could: list[str] = []
    deny: list[str] = []
    exposure, blast, place_notes = _placement(candidate.image, asked)
    notes.extend(place_notes)
    if exposure and blast is None:
        blast = 0
    bound = _digests(candidate.image)
    unbind: list[str] = []
    if scan.other:
        unbind.append(f"the report is of {scan.other}, not a container image")
    if asked.expect_digest:
        if asked.expect_digest not in bound:
            unbind.append("the report is not of the digest this change names")
            bound = set()
        else:
            bound = {asked.expect_digest}
    elif bound:
        could.append("which image the change names was not given (--expect-digest), so this is only about the report")
    else:
        unbind.append("the report names no digest, so a tag can move to another image")
    if asked.platform:
        if not scan.platform:
            could.append("the report does not say which platform it read")
        elif scan.platform != asked.platform:
            unbind.append(f"the report is of {scan.platform} and this change is {asked.platform}")
            bound = set()
    if asked.offline and asked.db_fetch_attempted:
        unbind.append("offline lock is on and the scan tried to fetch a database, so its findings are not trusted")
        bound = set()
    if scan.blind == "its database was not valid":
        unbind.append(scan.blind)
        bound = set()
    same = {candidate.image.image_id} if bound else set()  # Some runtimes report the id and not the digest
    if asked.running_digest and bound and asked.running_digest not in bound | same:
        deny.append(f"the node is running {asked.running_digest} and the report is of {next(iter(bound))}")
    elif asked.running_digest and not bound:
        could.append("the node named an image id and the report is not bound to one, so they were not compared")

    built = scan.data or asked.db_built
    if scan.made is not None:
        if scan.made > now + timedelta(days=1):
            could.append("the scan is dated after this clock")
        elif built is not None and built <= now + timedelta(days=1):
            built = min(built, scan.made)  # A scan knows no hole that was published after it
    could.extend(asked.odd)
    if built is None:
        could.append("the report does not say how old its vulnerability data were, and --db-built was not given")
    elif built > now + timedelta(days=1):
        could.append("the vulnerability data are dated after this clock")
    elif now - built > asked.max_db_age:
        days = (now - built).days
        could.append(f"the vulnerability data were {days} days old; this decision allows {asked.max_db_age.days}")
    if scan.blind and scan.blind not in unbind:
        could.append(scan.blind)
    if scan.unsure:
        could.append(scan.unsure)
    if scan.ended:
        could.append(f"{scan.ended} gets no more advisories")
    could.extend(candidate.incomplete)
    if candidate.unread:
        could.append(f"{candidate.unread} entries were not read as findings")
    lost = candidate.says.get("lost")
    if isinstance(lost, int) and lost and not candidate.unread:
        could.append(f"{lost} entries of the report were not read")
    if (candidate.sbom or candidate.format in ("cyclonedx", "spdx")) and not candidate.findings:
        could.append("this is a list of packages, not a scan of holes")
    if candidate.suppressed:
        notes.append(f"the scanner set {len(candidate.suppressed)} aside by its own rules; they are not decided here")
    classes = candidate.says.get("classes") or []
    if any(c in {"misconfig", "license"} for c in classes if isinstance(c, str)):
        notes.append("misconfiguration and license results were not imported")

    findings = list(candidate.findings)
    if vex is not None:
        prefixes = products or vexmod.rhel_products(candidate.image.distro)
        applied = vexmod.apply(findings, vex, prefixes)
        findings = applied.kept
        if applied.excluded:
            notes.append(f"{len(applied.excluded)} findings dropped by Red Hat VEX on an rpm it covers")
        notes.extend(applied.notes)
    elif any(f.vex for f in findings):
        notes.append("VEX statements carried on the findings were read; a language package does not inherit one")
    kept: list[Finding] = []
    for f in findings:
        if _os_not_affected(f):
            notes.append(f"{f.cve} on {f.package.name} was dropped: VEX says not affected, and it is an OS package")
            continue
        if f.package.ecosystem not in _OS and any(_vex_status(x) in _NOT_AFFECTED for x in f.vex):
            notes.append(f"{f.cve} on {f.package.name} kept: a VEX statement was not applied to a language package")
        kept.append(f)
    findings = kept

    if candidate.format == "trivy" and not candidate.packages:
        could.append("the report has no package list; trivy --list-all-pkgs is what says a package was read")
    if candidate.format == "grype":
        could.append(
            "a Grype report lists packages it found a hole in, not every package, so it cannot by itself allow a change"
        )
    have = {p.ecosystem for p in candidate.packages} | {f.package.ecosystem for f in findings}
    for eco in asked.required_ecosystems:
        if eco not in have:
            could.append(f"no {eco} package was in the report, so that kind was not looked at")
    if asked.kev is None:
        could.append("the CISA KEV catalog was not given (--kev), so a known-exploited hole would not be marked")
    elif asked.kev.shortfall():
        could.append(f"the KEV catalog declares {asked.kev.shortfall()} entries that were not read")
    else:
        notes.append(asked.kev.describe())
        released = _when(asked.kev.date_released)
        if released is None:
            could.append("the KEV catalog does not say when it was released")
        elif now - released > _KEV_AGE:
            could.append(f"the KEV catalog is {(now - released).days} days old")

    baseline_cves: set[str] | None = None
    unlike = _unlike(baseline, asked) if baseline is not None else ""
    if baseline is not None and unlike:
        could.append(f"the baseline was not used: {unlike}")
    elif baseline is not None:
        baseline_cves = {f.cve.upper() for f in baseline.findings}
        notes.append("compared with a report of what already runs")
    else:
        notes.append("no report of what already runs: every hole in this image is introduced by the change")

    if asked.secrets:
        if bound and not unbind:
            rules = ", ".join(s.rule for s in asked.secrets[:5])
            deny.append(f"a secret was named ({rules}); the value is withheld")
        else:
            could.append("a secret was named in a report that is not bound to this image, so it was not counted")

    rows: list[dict[str, Any]] = []
    for f in findings:
        entry = asked.kev.get(f.cve) if asked.kev is not None else None
        kev = f.known_exploited or entry is not None
        gate = gating_severity(f.severity, f.cvss, kev)
        severe = kev or gate in _HIGH
        change = _change(f.cve, baseline_cves, exposure, asked.baseline_exposure)
        grant = _grant_for(f.cve, bound, asked.grants, now)
        if unbind or not bound:
            disposition = "not-trusted"
        elif grant is not None:
            disposition = "excepted"
        elif change == "pre-existing" and (exposure in _SHOWN or exposure == "none" or not severe):
            disposition = "pre-existing"
        elif exposure == "none":
            disposition = "not-on-shown-path"
        elif not severe and gate_unknown(f):
            disposition = "severity-unknown"
        elif exposure in _SHOWN and severe and change in {"introduced", "widened"}:
            disposition = "deny"
        elif exposure in _SHOWN:
            disposition = "report"
        elif severe:
            disposition = "reach-unknown"
        else:
            disposition = "report"
        if disposition == "deny":
            why = "known exploited" if kev else gate
            deny.append(f"{f.cve} in {f.package.name} is {why} on a {exposure} path and {change}")
        elif disposition == "severity-unknown":
            could.append(f"{f.cve} in {f.package.name}: the scanner does not say how severe it is")
        elif disposition == "reach-unknown":
            could.append(f"{f.cve} in {f.package.name} is {gate} and where the image will be reached was not given")
        weight = _EXPOSURE.get(exposure)
        score = None
        if weight is not None and blast is not None:
            base = f.cvss if f.cvss is not None else ranking.SEVERITY_BASE.get(f.severity, 5.0)
            score = round(base * weight * (1.0 + blast / 10.0) * (2.0 if kev else 1.0), 1)
        rows.append(
            {
                "cve": f.cve,
                "package": f.package.name,
                "ecosystem": f.package.ecosystem,
                "severity": f.severity,
                "gate": gate,
                "knownExploited": kev,
                "change": change,
                "disposition": disposition,
                "score": score,
                **({"exceptedBy": grant.owner, "exceptedUntil": grant.expires.strftime("%Y-%m-%d")} if grant else {}),
            }
        )
    rows.sort(key=lambda r: (-(r["score"] or 0), r["cve"], r["package"]))
    if exposure == "" and not any(r["disposition"] == "reach-unknown" for r in rows):
        notes.append("where this image will be reached was not given")

    ignored: list[str] = []
    for g in asked.grants:
        if not bound or g.digest not in bound:
            ignored.append(f"{g.cve} was not applied: its digest is not the one this change is bound to")
        elif g.expires <= now:
            ignored.append(f"{g.cve} was not applied: it expired {g.expires.strftime('%Y-%m-%d')}")
        elif not any(r["cve"] == g.cve and r["disposition"] == "excepted" for r in rows):
            notes.append(f"exception {g.cve} for {g.owner} matched no finding")

    # A proven refusal wins. What was not checked still wins over an allow.
    if deny:
        state = "deny"
        headline = "deny: " + deny[0]
    elif could or unbind:
        state = "not-determined"
        headline = "not determined: " + (unbind[0] if unbind else could[0])
    else:
        state = "allow"
        headline = "allow: nothing introduced on a shown path was refused"
    could = list(dict.fromkeys([*unbind, *could]))
    deny = list(dict.fromkeys(deny))
    caveats = [_CAVEAT]
    if any(r["disposition"] == "not-on-shown-path" for r in rows):
        caveats.append("One hole is not on a shown path. That does not decide the hole.")
    return {
        "verdict": state,
        "headline": headline,
        "naiveGate": _naive(candidate, asked.secrets),
        "image": candidate.image.as_dict(),
        "boundDigests": sorted(bound),
        "exposure": exposure or "unknown",
        "blast": blast,
        "deny": deny,
        "couldNotCheck": could,
        "exceptionsIgnored": ignored,
        "caveats": caveats,
        "findings": rows,
        "findingsTotal": len(rows),
        "secrets": [{"rule": s.rule, "category": s.category, "severity": s.severity} for s in asked.secrets],
        "secretsTotal": len(asked.secrets),
        "notes": list(dict.fromkeys(notes)),
        "limits": list(_LIMITS),
    }


def exit_code(r: Mapping[str, Any]) -> int:
    return {"allow": 0, "deny": 1}.get(str(r.get("verdict")), 5)


def text(r: Mapping[str, Any]) -> str:
    lines = [
        f"kube-noob vuln verdict: {r['verdict']}",
        str(r["headline"]),
        f"a gate that only counts criticals and secrets would say: {r['naiveGate']}",
        f"exposure: {r['exposure']}",
    ]
    if r["boundDigests"]:
        lines.append("bound: " + ", ".join(r["boundDigests"]))
    for key, title in (("deny", "refused"), ("couldNotCheck", "not checked")):
        for item in r[key]:
            lines.append(f"{title}: {item}")
    for row in r["findings"][:_SHOWN_FINDINGS]:
        score = "" if row["score"] is None else f" {row['score']}"
        lines.append(f"{row['disposition']}{score} {row['cve']} {row['package']} {row['gate']} {row['change']}")
    if r["findingsTotal"] > _SHOWN_FINDINGS:
        lines.append(f"and {r['findingsTotal'] - _SHOWN_FINDINGS} more findings: --format json has them")
    for item in r.get("exceptionsIgnored") or []:
        lines.append(f"exception not applied: {item}")
    for item in r["caveats"]:
        lines.append(f"caveat: {item}")
    for item in r["notes"]:
        lines.append(f"worth knowing: {item}")
    lines.append("limits:")
    lines.extend(f"  - {x}" for x in r["limits"])
    return "\n".join(lines)
