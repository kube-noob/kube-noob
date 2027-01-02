"""What other tools found, read into one form for ``kube-noob findings`` (G733).

One report is one look of one tool at one thing. What the store needs of it is not only what it lists but what its
silence means: a finding that is not in a report was fixed only when the tool looked at the same thing again and could
have listed it. So each look says whether it was whole, and if not, why.

Read are the reports of Trivy, Grype and RHACS for an image, CycloneDX with vulnerabilities, SARIF 2.1.0 of any tool,
PolicyReports (Kyverno writes them, and others through adapters) and the alerts of RHACS (``GET /v1/alerts``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import yaml

from kube_noob import sanitize, yamlio
from kube_noob.errors import ConfigError
from kube_noob.vuln import coverage, reports
from kube_noob.vuln.compare import spelled
from kube_noob.vuln.rank import parse_ref

Obj = dict[str, Any]
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
MAX_BYTES = reports.MAX_BYTES

#: What one look says of one finding. ``HIDDEN``: the tool saw it and left it out by a rule of its own. ``SKIPPED``: a
#: policy that did not judge the object this time. ``ERROR``: it tried and could not say.
OPEN, PASSED, HIDDEN, SKIPPED, ERROR = "open", "passed", "hidden", "skipped", "error"
#: When one look says two things of one finding (a pod that fails beside its successor that passes), the first counts
_FIRST = (OPEN, ERROR, HIDDEN, SKIPPED, PASSED)

_POLICY_REPORTS = ("PolicyReport", "ClusterPolicyReport", "Report", "ClusterReport")
_POLICY_GROUPS = ("wgpolicyk8s.io", "openreports.io")
#: The letters Kubernetes makes the end of a name from (k8s.io/apimachinery/pkg/util/rand)
_END = "[bcdfghjklmnpqrstvwxz2456789]"
_OF_A_SET = re.compile(rf"(.+)-(?:{_END}{{8,10}})-{_END}{{5}}\Z")
_OF_A_JOB = re.compile(rf"(.+)-\d{{8}}-{_END}{{5}}\Z")
_OF_A_DAEMON = re.compile(rf"(.+)-{_END}{{5}}\Z")
_A_RUN = re.compile(r"(.+)-\d{8}\Z")
_A_SET = re.compile(rf"(.+)-{_END}{{8,10}}\Z")
_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "low"}


@dataclass(frozen=True)
class Key:
    """What makes two findings the same one. A vulnerability is the same whoever tells of it. A rule is its tool's."""

    kind: str  # vulnerability | check
    id: str
    on: str  # registry/repository, Kind/namespace/name, or a file
    package: str = ""
    tool: str = ""  # of a check
    scope: str = ""  # of a check: which cluster, or which run of the tool

    def row(self) -> list[str]:
        return [self.kind, self.id, self.on, self.package, self.tool, self.scope]


@dataclass
class Told:
    """One finding in one look."""

    state: str
    severity: str = "unknown"
    title: str = ""
    version: str = ""
    fix: str = ""
    aliases: frozenset[str] = frozenset()

    def also(self, other: Told) -> None:
        if _FIRST.index(other.state) < _FIRST.index(self.state):
            self.state = other.state
        if SEVERITIES.index(other.severity) < SEVERITIES.index(self.severity):
            self.severity = other.severity
        self.title = self.title or other.title
        self.version = ", ".join(dict.fromkeys(x for x in (*self.version.split(", "), other.version) if x))
        self.fix = ", ".join(dict.fromkeys(x for x in (*self.fix.split(", "), other.fix) if x))
        self.aliases |= other.aliases


@dataclass
class Look:
    tool: str
    scope: str  # the repository of an image, a cluster, or the name of the report
    file: str
    ref: str = ""  # which image of the repository: its tag, or its digest
    platform: str = ""  # of an image, where it is not linux/amd64
    at: datetime | None = None
    #: What it says, by the finding and the image it is in, or the alert that tells of it
    told: dict[tuple[Key, str], Told] = field(default_factory=dict)
    #: Why something that is not listed may still be there. Empty when the look was whole.
    partly: str = ""
    #: The rules the tool says it asked, when it lists also those that found nothing
    asked: frozenset[str] | None = None
    #: It lists what it judged, and not what it did not get to: only what it says passed is fixed
    only_told: bool = False
    #: The classes of package it has a part for (os, language), where the lack of one is no proof of anything
    classes: frozenset[str] | None = None
    #: The classes of package of which some may be there without being known
    unknown: frozenset[str] = frozenset()
    notes: list[str] = field(default_factory=list)

    def tell(self, key: Key, told: Told, ref: str = "") -> None:
        at = key, ref or self.ref
        if at in self.told:
            self.told[at].also(told)
        else:
            self.told[at] = told


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _rows(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _line(v: Any, most: int = 300) -> str:
    return sanitize.one_line(v)[:most].strip() if isinstance(v, str) else ""


def _level(v: Any) -> str:
    said = _line(v).lower().removesuffix("_severity")
    return {"important": "high", "moderate": "medium", "negligible": "low", "info": "low", "informational": "low"}.get(
        said, said if said in SEVERITIES else "unknown"
    )


def class_of(key: Key) -> str:
    return "os" if key.package.partition("/")[0] in ("deb", "apk", "rpm") else "language"


# -- an image ---------------------------------------------------------------------------------------------------------


def _image(r: reports.ScanReport, file: str, name: str) -> Look:
    if r.sbom:
        raise ConfigError(f"{file}: a list of packages (SBOM) names no findings. Give the scanner's report")
    scan = coverage.of_report(file, r)
    if scan.other:
        raise ConfigError(f"{file}: a report of a {scan.other}, and not of an image")
    given = parse_ref(name) if name else None
    named = [x for x in (parse_ref(n) for n in (*r.image.names, *r.image.digests)) if x.repository]
    if given and named and given.repository not in {x.repository for x in named}:
        raise ConfigError(f"{file}: it is of {named[0].repository}, and was given the name {name}")
    ref = named[0] if named else given
    if ref is None or not ref.repository:
        raise ConfigError(f"{file}: it does not say which image it is of. Give the name: -r NAME={file}")
    which, other = ref.tag or ref.digest or "latest", ""
    if scan.platform and scan.platform != "linux/amd64":
        other = scan.platform
        which += f" ({other})"
    partly = scan.blind or scan.unsure
    if not partly and r.format == "cyclonedx":
        partly = "a CycloneDX report does not say whether the scanner could read everything"
    if not partly and (r.unread or r.says.get("lost")):
        partly = "some of its entries could not be read"
    unknown = bool(r.incomplete) and bool(r.says.get("unnamed"))
    if not partly and r.incomplete and not unknown:
        partly = "it says itself that it is not complete"
    own = bool(r.says.get("own"))
    look = Look("kube-noob" if own else r.format, f"{ref.registry}/{ref.repository}", file, which, other, scan.made)
    look.partly = partly
    look.unknown = frozenset({"language"}) if unknown else frozenset()
    if r.format == "trivy" and not own:
        held = {"os-pkgs": "os", "lang-pkgs": "language"}
        look.classes = frozenset(held[c] for c in r.says.get("classes") or [] if c in held)
        if look.classes and scan.blind.endswith(coverage.NO_SYSTEM_PART):
            look.partly = ""  # it is whole for what it has a part for
    # A package with nothing but a kernel's header files has none of its holes: the kernel that runs is the node's.
    headers = set(r.says.get("headers") or ()) if own else set()
    if apart := sum(f.package.name in headers for f in r.findings):
        holes = sanitize.many(apart, "hole")
        look.notes.append(
            f"{file}: {holes} of the Linux kernel are left out, since the image has only its header files"
        )
    for state, found in ((OPEN, r.findings), (HIDDEN, r.suppressed)):
        for f in found:
            if f.package.name in headers:
                continue
            (kind, package), version = spelled(f.package)
            key = Key("vulnerability", f.cve, look.scope, f"{kind or 'other'}/{package}")
            # An advisory of several CVEs is no other name of any of them, and two CVEs are never one.
            ids = {f.cve, f.vuln_id, *f.aliases}
            several = sum(i.startswith("CVE-") for i in ids) > 1
            names = frozenset() if several else frozenset(i for i in ids - {f.cve} if not i.startswith("CVE-"))
            if not several and not f.cve.startswith("CVE-"):
                names = frozenset(ids - {f.cve})
            look.tell(key, Told(state, _level(f.severity), _line(f.title), version, f.fix_version, names))
    return look


# -- SARIF ------------------------------------------------------------------------------------------------------------


def _place(result: Obj) -> str:
    """The object a result is of, or else the file. Not the line: it moves with every change above it."""
    for loc in _rows(result.get("locations")):
        for logical in _rows(loc.get("logicalLocations")):
            if said := _line(logical.get("fullyQualifiedName")) or _line(logical.get("name")):
                return said
    for loc in _rows(result.get("locations")):
        uri = _line(_dict(_dict(loc.get("physicalLocation")).get("artifactLocation")).get("uri"), 1000)
        if uri:
            return uri.removeprefix("file://").removeprefix("./")
    return ""


def _score(v: Any) -> str:
    try:
        n = float(v)
    except (TypeError, ValueError):
        return ""
    return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low" if n > 0 else ""


def _sarif_run(run: Obj, file: str, name: str) -> Look:
    driver = _dict(_dict(run.get("tool")).get("driver"))
    tool = _line(driver.get("name"), 80).lower()
    if not tool:
        raise ConfigError(f"{file}: a SARIF run that does not name its tool")
    scope = name or _line(_dict(run.get("automationDetails")).get("id"), 200).strip("/") or file.rsplit("/", 1)[-1]
    look = Look(tool, scope, file)
    listed = _rows(driver.get("rules")) + [
        r for e in _rows(_dict(run.get("tool")).get("extensions")) for r in _rows(e.get("rules"))
    ]
    rules = {_line(r.get("id"), 200): r for r in listed if r.get("id")}
    calls = _rows(run.get("invocations"))
    results = run.get("results")
    fired = set()
    for x in _rows(results):
        index = x.get("ruleIndex")
        rule_id = _line(x.get("ruleId"), 200) or _line(_dict(x.get("rule")).get("id"), 200)
        own = _rows(driver.get("rules"))
        if not rule_id and isinstance(index, int) and 0 <= index < len(own):
            rule_id = _line(own[index].get("id"), 200)
        if not rule_id:
            look.partly = "a result of it does not say which rule it is of"
            continue
        fired.add(rule_id)
        rule = rules.get(rule_id, {})
        kind = x.get("kind") or "fail"
        if x.get("baselineState") == "absent" or kind == "pass":
            state = PASSED
        elif kind in ("notApplicable", "informational"):
            state = SKIPPED
        elif kind in ("open", "review"):
            state = ERROR
        else:
            state = HIDDEN if _suppressed(x) else OPEN
        level = x.get("level") or _dict(rule.get("defaultConfiguration")).get("level") or "warning"
        severity = (
            _score(_dict(x.get("properties")).get("security-severity"))
            or _score(_dict(rule.get("properties")).get("security-severity"))
            or _LEVELS.get(str(level), "medium")
        )
        title = _line(_dict(rule.get("shortDescription")).get("text")) or _line(rule.get("name"))
        look.tell(Key("check", rule_id, _place(x) or scope, "", tool, scope), Told(state, severity, title))
    # Kubescape lists the rules that found something and a few that it could not place. One that lists all it asks has
    # more that are silent.
    if len(set(rules) - fired) > len(fired):
        look.asked = frozenset(rules)
    if not isinstance(results, list):
        look.partly = "the run has no list of results: the tool did not get to them"
    elif any(c.get("executionSuccessful") is False for c in calls):
        look.partly = "the tool says that its run failed"
    elif any(
        n.get("level") == "error"
        for c in calls
        for part in ("toolExecutionNotifications", "toolConfigurationNotifications")
        for n in _rows(c.get(part))
    ):
        look.partly = "the tool reports errors of its own run"
    elif not results and not rules and not calls:
        look.partly = "it is empty: no result, no rule and no word on whether the tool ran to its end"
    written = [t for c in calls if (t := c.get("endTimeUtc") or c.get("startTimeUtc"))]
    times = [coverage.moment(t) for t in written]
    if None in times:
        look.partly = look.partly or "it has a time that cannot be read"
    look.at = max((t for t in times if t), default=None)
    return look


def _suppressed(result: Obj) -> bool:
    """SARIF 2.1.0, 3.27.23: a suppression that is under review or was rejected does not suppress."""
    return any((s.get("status") or "accepted") == "accepted" for s in _rows(result.get("suppressions")))


# -- PolicyReports and alerts -----------------------------------------------------------------------------------------


def workload(kind: str, name: str) -> tuple[str, str]:
    """The name without the end that Kubernetes makes up, so that the next pod of a Deployment is the same thing."""
    if kind == "Pod":
        if m := _OF_A_JOB.fullmatch(name):
            return "CronJob pods", m[1]
        if m := _OF_A_SET.fullmatch(name):
            return "Deployment pods", m[1]
        if m := _OF_A_DAEMON.fullmatch(name):
            return "Pods", m[1]
    if kind == "Job" and (m := _A_RUN.fullmatch(name)):
        return "CronJob jobs", m[1]
    if kind == "ReplicaSet" and (m := _A_SET.fullmatch(name)):
        return "Deployment sets", m[1]
    return kind, name


def _object(ref: Obj, namespace: str = "") -> str:
    kind, name = workload(_line(ref.get("kind"), 100), _line(ref.get("name"), 260))
    ns = _line(ref.get("namespace"), 100) or namespace
    return "/".join(x for x in (kind, ns, name) if x)


def _policy_reports(docs: Iterable[Obj], file: str, name: str, cut: str) -> list[Look]:
    """One look for each tool that wrote results. A report that is missing says nothing: when the controller that
    writes them falls behind, the reports of an object are not there, and the object is as it was."""
    scope = name or file.rsplit("/", 1)[-1]
    looks: dict[str, Look] = {}
    states = {"fail": OPEN, "warn": OPEN, "pass": PASSED, "skip": SKIPPED, "error": ERROR}
    for doc in docs:
        own = _dict(doc.get("scope"))
        ns = _line(_dict(doc.get("metadata")).get("namespace"), 100)
        for r in _rows(doc.get("results")):
            tool = (_line(r.get("source"), 80) or _line(doc.get("source"), 80) or "policy report").lower()
            # It signs with the kind of the policy since there are several (KyvernoValidatingPolicy).
            tool = "kyverno" if tool.startswith("kyverno") else tool
            look = looks.setdefault(tool, Look(tool, scope, file, partly=cut, only_told=True))
            policy, rule = _line(r.get("policy"), 260), _line(r.get("rule"), 260)
            state = states.get(str(r.get("result") or r.get("status")).lower())
            of = [_object(x, ns) for x in _rows(r.get("resources") or r.get("subjects"))] or [_object(own, ns)]
            if not policy or state is None or not all(of):
                look.partly = "a result of it has no policy, no object or no known outcome"
                continue
            for on in of:
                key = Key("check", f"{policy}/{rule}" if rule else policy, on, "", tool, scope)
                look.tell(key, Told(state, _level(r.get("severity")), _line(r.get("category"))))
    return list(looks.values()) or [Look("policy report", scope, file, partly=cut or "it holds no result",
                                         only_told=True)]  # fmt: skip


def _alerts(doc: Obj, file: str, name: str) -> list[Look]:
    """RHACS's list of alerts (storage.ListAlert). Central gives a page of them, and nothing in it says so."""
    looks: dict[str, Look] = {}
    stopped = 0
    kinds = {
        "DEPLOYMENT": "Deployment", "SECRETS": "Secret", "CONFIGMAPS": "ConfigMap", "CLUSTER_ROLES": "ClusterRole",
        "CLUSTER_ROLE_BINDINGS": "ClusterRoleBinding", "NETWORK_POLICIES": "NetworkPolicy", "NODE": "Node",
        "SECURITY_CONTEXT_CONSTRAINTS": "SecurityContextConstraints", "EGRESS_FIREWALLS": "EgressFirewall",
    }  # fmt: skip
    for a in _rows(doc.get("alerts")):
        where, policy = _dict(a.get("commonEntityInfo")), _dict(a.get("policy"))
        deployment = _dict(a.get("deployment"))
        of = deployment or _dict(a.get("resource")) or _dict(a.get("node"))
        cluster = name or _line(where.get("clusterName") or deployment.get("clusterName"), 200) or "cluster"
        look = looks.setdefault(cluster, Look("rhacs", cluster, file, only_told=True))
        state = a.get("state", "ACTIVE")
        if state in ("ATTEMPTED", 3):
            stopped += 1
            continue
        kind = _line(deployment.get("deploymentType"), 60) or kinds.get(str(where.get("resourceType", "DEPLOYMENT")))
        ns = _line(where.get("namespace") or deployment.get("namespace"), 100)
        on = "/".join(x for x in (kind, ns, _line(of.get("name"), 260)) if x)
        known = (
            {"ACTIVE": OPEN, 0: OPEN, "RESOLVED": PASSED, 2: PASSED}.get(state)
            if isinstance(state, str | int)
            else None
        )
        if known == PASSED and not a.get("id"):
            look.partly = "an alert that was resolved has no id, so which one it was is not known"
            continue
        if not policy.get("name") or not of.get("name") or known is None:
            look.partly = "an alert of it has no policy, no object or no known state"
            continue
        # An alert keeps its id until it is resolved, and the next one of the policy has another: an old page with an
        # alert that was resolved last year says nothing of the one that is open now.
        key = Key("check", _line(policy["name"], 260), on, "", "rhacs", cluster)
        told = Told(known, _level(policy.get("severity")), _line(policy.get("description")))
        look.tell(key, told, _line(a.get("id"), 80))
    found = list(looks.values()) or [Look("rhacs", name or "cluster", file, partly="it holds no alert", only_told=True)]
    if stopped:
        found[0].notes.append(f"{sanitize.many(stopped, 'attempt')} that RHACS stopped left nothing to fix")
    return found


# -- any file ---------------------------------------------------------------------------------------------------------


def read(text: str, file: str, name: str = "") -> list[Look]:
    """Every look in one file. ``name`` is what the reader calls the image, the cluster or the run."""
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise ConfigError(f"{file}: larger than {MAX_BYTES} bytes")
    doc: Any = None
    if text.lstrip()[:1] == "{":
        try:
            doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
        except (ValueError, RecursionError) as exc:
            raise ConfigError(f"{file}: no JSON that can be read ({_line(str(exc), 120)})") from exc
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        if doc.get("version") != "2.1.0":
            raise ConfigError(f"{file}: SARIF of version {_line(str(doc.get('version')), 20)}, and only 2.1.0 is read")
        if not (runs := _rows(doc["runs"])):
            raise ConfigError(f"{file}: SARIF without a run: the tool did not get to looking")
        return [_sarif_run(run, file, name) for run in runs]
    if isinstance(doc, dict) and isinstance(doc.get("alerts"), list):
        return _alerts(doc, file, name)
    if doc is None:
        try:
            return _objects(sanitize.safe_load_all_bounded(text), file, name)
        except (yaml.YAMLError, sanitize.YamlTooDeep, RecursionError) as exc:
            raise ConfigError(f"{file}: no YAML that can be read ({sanitize.yaml_problem(exc)})") from None
    if isinstance(doc.get("kind"), str) and "apiVersion" in doc:
        return _objects([doc], file, name)
    try:
        return [_image(reports.parse(text, file, sanitize.MAX_JSON_DEPTH_FILE), file, name)]
    except reports.ReportError as exc:
        raise ConfigError(str(exc)) from exc


def _objects(docs: Iterable[Any], file: str, name: str) -> list[Look]:
    flat: list[Any] = []
    cut, listed = "", False
    for d in docs:
        if yamlio.is_list_kind(d):
            listed = True
            cut = cut or ("the list is one page of a longer one" if yamlio.continuation(d) else "")
            if not isinstance(d["items"] or [], list):
                raise ConfigError(f"{file}: a {_line(d.get('kind'), 40)} whose items are no list")
            flat += d["items"] or []
        else:
            flat.append(d)
    held = [
        d
        for d in flat
        if isinstance(d, dict)
        and (d.get("kind") in _POLICY_REPORTS or "results" in d)
        and str(d.get("apiVersion")).partition("/")[0] in _POLICY_GROUPS
    ]
    if not held and (flat or not listed):
        raise ConfigError(
            f"{file}: no report that is read here (Trivy, Grype, RHACS, CycloneDX, SARIF 2.1.0, PolicyReport)"
        )
    return _policy_reports(held, file, name, cut)
