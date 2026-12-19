"""What the API server's audit policy lets the audit log show (G490).

The audit-log reader (runtime.py) holds that a log can only take a verdict away, and that a log which shows nothing
is not evidence that nothing happened. One reason a log shows nothing is the policy that wrote it: rules are checked
in order, the first that matches decides, a rule at level `None` writes nothing for the requests it matches, and a
request no rule matches is not written at all. A policy that mutes `pods/exec` writes the same quiet log as a
cluster where nobody ran a command.

Given the policy, each request the verdict relies on the log to show -- a command run in a pod, an ephemeral
container, the kubelet's API, a token minted for an account, a change to RBAC, a NetworkPolicy, a workload -- is put
to it, for any user and any namespace. Every rule that would leave one unwritten, for anybody, is named; the log then
cannot support a verdict about it (the whole report is undetermined), because the person the rule mutes may be the
one who did it. Matching follows `k8s.io/apiserver/pkg/audit/policy/checker.go`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kube_noob.errors import BudgetExceeded, ConfigError

API_VERSIONS = frozenset({"audit.k8s.io/v1"})
_LEVELS = frozenset({"None", "Metadata", "Request", "RequestResponse"})


_WRITE_VERBS = ("create", "update", "patch", "delete", "deletecollection")
#: A write that is not long-running is written at RequestReceived and ResponseComplete only, and the reader keeps
#: RequestReceived only for the requests that put somebody in a pod or on a node, or mint a token: for every other
#: write, a policy that omits ResponseComplete writes nothing the reader keeps (rt6 F2).
_WRITTEN = frozenset({"ResponseComplete"})
#: An exec or attach is long-running: while it is open it is written at RequestReceived and ResponseStarted.
_ENTERED = frozenset({"RequestReceived", "ResponseStarted"})
_KEPT_WHEN_RECEIVED = frozenset({"RequestReceived", "ResponseComplete"})


@dataclass(frozen=True)
class Probe:
    what: str
    verbs: tuple[str, ...]
    #: The API group asked for; "*" stands for any group.
    group: str
    #: The resource asked for; "" stands for every resource of the group (a write to any of them matters).
    resource: str
    namespaced: bool = True
    #: Any one of these stages written is enough for the reader to see the request.
    stages: frozenset[str] = _WRITTEN
    #: Made by a ServiceAccount: the token checks read only those.
    by_account: bool = False


_GROUPS = {
    "jobs": "batch",
    "cronjobs": "batch",
    "deploymentconfigs": "apps.openshift.io",
    "pods": "",
    "replicationcontrollers": "",
}


def probes() -> tuple[Probe, ...]:
    """Every request the containment verdict relies on the log to show, generated from the reader's own tables so the
    two cannot drift apart (rt6 F1: thirteen writes the reader acts on were never asked about)."""
    from kube_noob.containment import runtime as rt

    out: list[Probe] = [
        # A WebSocket exec is a GET; a SPDY one is a POST, audited as create.
        Probe("a command run in a pod (pods/exec)", ("create", "get"), "", "pods/exec", stages=_ENTERED),
        Probe("a terminal attached to a pod (pods/attach)", ("create", "get"), "", "pods/attach", stages=_ENTERED),
        # G536: a port forwarded into a pod is long-running like an exec; a proxied request to its ports may not be,
        # and the reader keeps it from RequestReceived as it keeps every way into a pod.
        Probe(
            "a port forwarded into a pod (pods/portforward)", ("create", "get"), "", "pods/portforward", stages=_ENTERED
        ),
        Probe(
            "a request proxied to a pod (pods/proxy)",
            ("get", "create", "update", "patch", "delete"),
            "",
            "pods/proxy",
            stages=_KEPT_WHEN_RECEIVED | _ENTERED,
        ),
        Probe("an ephemeral container added to a pod", ("update", "patch"), "", "pods/ephemeralcontainers"),
        Probe(
            "the kubelet's API (nodes/proxy)",
            ("get", "create", "update", "patch", "delete"),
            "",
            "nodes/proxy",
            namespaced=False,
            stages=_KEPT_WHEN_RECEIVED | _ENTERED,
        ),
        Probe(
            "a token minted for a ServiceAccount", ("create",), "", "serviceaccounts/token", stages=_KEPT_WHEN_RECEIVED
        ),
        Probe(
            "a certificate approved",
            ("update", "patch"),
            "certificates.k8s.io",
            "certificatesigningrequests/approval",
            namespaced=False,
        ),
        Probe("a namespace changed", _WRITE_VERBS, "", "namespaces", namespaced=False),
        Probe("a ServiceAccount changed", _WRITE_VERBS, "", "serviceaccounts"),
        Probe("an APIService written", _WRITE_VERBS, "apiregistration.k8s.io", "apiservices", namespaced=False),
        Probe(
            "a request made by a ServiceAccount",
            ("get", "list", "watch", *_WRITE_VERBS),
            "*",
            "",
            stages=frozenset({"ResponseComplete", "ResponseStarted"}),
            by_account=True,
        ),
    ]
    # G544: what the tamper reader reads back. A policy that does not write these leaves a blinded sensor unseen.
    # ConfigMap writes are not asked about: upstream's own policy drops the leader-election ConfigMaps' writes, and a
    # probe cannot tell those from a sensor's rules; the DaemonSet is asked about as a workload below.
    out += [
        Probe("a sensor pod deleted (pods)", ("delete", "deletecollection"), "", "pods"),
        Probe(
            "a Tetragon TracingPolicy changed (cilium.io)",
            _WRITE_VERBS,
            "cilium.io",
            "tracingpolicies",
            namespaced=False,
        ),
        Probe(
            "a Tetragon TracingPolicyNamespaced changed (cilium.io)",
            _WRITE_VERBS,
            "cilium.io",
            "tracingpoliciesnamespaced",
        ),
        Probe(
            "OpenShift's audit profile changed (apiservers.config.openshift.io)",
            ("update", "patch"),
            "config.openshift.io",
            "apiservers",
            namespaced=False,
        ),
    ]
    for resource in sorted(rt._WORKLOADS):
        out.append(Probe(f"a workload changed ({resource})", _WRITE_VERBS, _GROUPS.get(resource, "apps"), resource))
    for group in ("authorization.openshift.io", "rbac.authorization.k8s.io"):
        out.append(Probe(f"RBAC changed ({group})", _WRITE_VERBS, group, "", namespaced=False))
        out.append(Probe(f"RBAC changed ({group})", _WRITE_VERBS, group, ""))
    for group in sorted(rt._NETWORK_GROUPS | rt._ADMISSION_GROUPS | rt._CLOUD_GROUPS | {"kyverno.io"}):
        out.append(Probe(f"a policy or guardrail changed ({group})", _WRITE_VERBS, group, ""))
        out.append(Probe(f"a policy or guardrail changed ({group})", _WRITE_VERBS, group, "", namespaced=False))
    return tuple(out)


@dataclass(frozen=True)
class Rule:
    index: int
    level: str
    users: tuple[str, ...]
    groups: tuple[str, ...]
    verbs: tuple[str, ...]
    namespaces: tuple[str, ...]
    resources: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]
    non_resource: bool
    omitted: frozenset[str]


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    omitted: frozenset[str]
    #: G528. Keys `audit.k8s.io/v1` does not define, by where they stand: a key this reader does not know may narrow
    #: what a rule matches, so a rule read without it may be credited with requests it never wrote.
    unknown: tuple[str, ...] = ()
    #: Where `omitManagedFields` is set (the policy, or a rule by index). It drops `metadata.managedFields` from the
    #: request and response bodies of Request and RequestResponse events; this reader reads neither body.
    managed_fields_omitted: tuple[str, ...] = ()


#: The keys of `audit.k8s.io/v1` Policy, PolicyRule and GroupResources (k8s.io/apiserver/pkg/apis/audit/v1/types.go).
_POLICY_KEYS = frozenset({"apiVersion", "kind", "metadata", "rules", "omitStages", "omitManagedFields"})
_RULE_KEYS = frozenset(
    {
        "level",
        "users",
        "userGroups",
        "verbs",
        "resources",
        "namespaces",
        "nonResourceURLs",
        "omitStages",
        "omitManagedFields",
    }
)
_GROUP_KEYS = frozenset({"group", "resources", "resourceNames"})


def _extra(found: Any, known: frozenset[str], where: str) -> list[str]:
    extra = sorted(k for k in map(str, found) if k not in known)
    return [f"{where} carries a key this reader does not know ({k:.80})" for k in extra]


def _strs(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"audit policy: {where} is not a list of strings")
    return tuple(value)


def parse(doc: Any) -> Policy:
    if not isinstance(doc, dict) or doc.get("kind") != "Policy" or doc.get("apiVersion") not in API_VERSIONS:
        raise ConfigError("audit policy: expected kind Policy, apiVersion audit.k8s.io/v1")
    policy_omit = frozenset(_strs(doc.get("omitStages"), "omitStages"))
    raw = doc.get("rules")
    if not isinstance(raw, list):
        raise ConfigError("audit policy: rules is not a list")
    rules: list[Rule] = []
    unknown = _extra(doc, _POLICY_KEYS, "the policy")
    managed = ["the policy"] if doc.get("omitManagedFields") is not None else []
    for i, r in enumerate(raw):
        if not isinstance(r, dict) or r.get("level") not in _LEVELS:
            raise ConfigError(f"audit policy: rule {i} has no level of None, Metadata, Request or RequestResponse")
        unknown += _extra(r, _RULE_KEYS, f"rule {i}")
        if r.get("omitManagedFields") is not None:
            managed.append(f"rule {i}")
        resources: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = []
        for g in r.get("resources") or []:
            if not isinstance(g, dict):
                raise ConfigError(f"audit policy: rule {i} resources holds something that is not a group")
            unknown += _extra(g, _GROUP_KEYS, f"rule {i}'s resources")
            group = g.get("group") or ""
            if not isinstance(group, str):
                raise ConfigError(f"audit policy: rule {i} names a group that is not a string")
            resources.append(
                (group, _strs(g.get("resources"), f"rule {i} resources"), _strs(g.get("resourceNames"), f"rule {i}"))
            )
        if r.get("resources") is not None and not isinstance(r.get("resources"), list):
            raise ConfigError(f"audit policy: rule {i} resources is not a list")
        rules.append(
            Rule(
                index=i,
                level=str(r["level"]),
                users=_strs(r.get("users"), f"rule {i} users"),
                groups=_strs(r.get("userGroups"), f"rule {i} userGroups"),
                verbs=_strs(r.get("verbs"), f"rule {i} verbs"),
                namespaces=_strs(r.get("namespaces"), f"rule {i} namespaces"),
                resources=tuple(resources),
                non_resource=bool(r.get("nonResourceURLs")) and not r.get("resources") and not r.get("namespaces"),
                omitted=policy_omit | frozenset(_strs(r.get("omitStages"), f"rule {i} omitStages")),
            )
        )
    return Policy(tuple(rules), policy_omit, tuple(unknown), tuple(managed))


def load(text: str) -> Policy:
    from kube_noob.yamlio import load_documents

    try:
        docs = load_documents(text)
    except BudgetExceeded:
        # A budget run out is the run's own refusal, never this file's (G524, rt30 M2).
        raise
    except Exception as exc:
        raise ConfigError(f"audit policy: not readable as YAML or JSON ({exc})") from exc
    if len(docs) != 1:
        raise ConfigError(f"audit policy: expected one document, found {len(docs)}")
    if docs[0].duplicate_keys:
        raise ConfigError("audit policy: a key is given twice")
    return parse(docs[0].data)


#: Resources whose requests bear on no verdict, which published policies mute for volume. A rule that mutes only these
#: is no gap for a probe that stands for many resources.
_BENIGN = frozenset(
    {
        "events",
        "leases",
        "endpoints",
        "endpointslices",
        "*/status",
        "nodes/status",
        "pods/status",
        "tokenreviews",
        "subjectaccessreviews",
        "selfsubjectaccessreviews",
        "selfsubjectrulesreviews",
    }
)


def _entry_matches(group: str, names: tuple[str, ...], object_names: tuple[str, ...], probe: Probe, verb: str) -> bool:
    if probe.group != "*" and group not in {probe.group, "*"}:
        return False
    if not names:
        # Upstream matches an entry with no resources before it looks at resourceNames (rt6 F7).
        return True
    if object_names and verb == "create":
        # A create names no object yet: a rule for named objects does not match it (rt6 F7).
        return False
    if not probe.resource:
        # Some resource of the group: any listed one counts, unless they are all ones no verdict reads, or the rule
        # names single objects (a leader-election ConfigMap), which no path out of a workload runs through.
        return not object_names and not set(names) <= _BENIGN
    base, _, sub = probe.resource.partition("/")
    return any(n in {probe.resource, "*"} or (bool(sub) and n == f"*/{sub}") or n == f"{base}/*" for n in names)


def _matches(rule: Rule, probe: Probe, verb: str) -> bool:
    """Whether the rule matches some request of this kind (`ruleMatches`, `ruleMatchesResource`). A namespaced probe
    stands for every namespace, and no namespaced request has the empty namespace; a cluster-scoped one has."""
    if rule.non_resource or (rule.verbs and verb not in rule.verbs):
        return False
    if probe.by_account and not _may_be_an_account(rule):
        return False
    if rule.namespaces:
        listed = set(rule.namespaces)
        if probe.namespaced and listed <= {""}:
            return False
        if not probe.namespaced and "" not in listed:
            return False
    if not rule.resources:
        return True
    return any(_entry_matches(g, n, o, probe, verb) for g, n, o in rule.resources)


def _may_be_an_account(rule: Rule) -> bool:
    """Whether some ServiceAccount is among the principals the rule names (any, when it names none)."""
    if rule.users and not any(u.startswith("system:serviceaccount:") for u in rule.users):
        return False
    return not rule.groups or any(
        g in {"system:serviceaccounts", "system:authenticated"} or g.startswith("system:serviceaccounts:")
        for g in rule.groups
    )


def _narrowed(rule: Rule, probe: Probe, verb: str) -> bool:
    """Whether the rule matches only some requests of this kind: some principals, namespaces, named objects, or --
    for a probe that stands for many resources -- only some of them."""
    if rule.users or rule.groups or (rule.namespaces and probe.namespaced):
        return True
    entries = [(n, o) for g, n, o in rule.resources if _entry_matches(g, n, o, probe, verb)]
    if not rule.resources:
        return False
    if all(n and o for n, o in entries):
        return True  # named objects only
    many = probe.group == "*" or not probe.resource
    # A probe for every resource of a group is decided only by an entry that takes the whole group.
    return many and not any(not n or "*" in n for n, _ in entries)


def _unwritten(policy: Policy, probe: Probe, verb: str) -> list[str]:
    """Why ``policy`` leaves some ``verb`` request of ``probe`` unwritten, one line per rule; [] when it writes all."""
    out: list[str] = []
    for rule in policy.rules:
        if not _matches(rule, probe, verb):
            continue
        if rule.level == "None" or probe.stages <= rule.omitted:
            out.append(f"{probe.what}, {verb}: rule {rule.index} writes nothing{_who(rule, probe)}")
        if not _narrowed(rule, probe, verb):
            return out
    out.append(f"{probe.what}, {verb}: no rule matches every such request, and one no rule matches is not written")
    return out


def blind(policy: Policy) -> list[str]:
    """Each request the verdict relies on that this policy leaves unwritten for somebody, and the rule that does."""
    out: list[str] = []
    for probe in probes():
        for verb in probe.verbs:
            out += _unwritten(policy, probe, verb)
    return sorted(set(out))


def unwritten(policy: Policy, probe: Probe, verb: str) -> str:
    """The first reason ``policy`` would not write one ``verb`` request of ``probe`` (`kube-noob drill`, G544); ""
    when it writes every such request."""
    found = _unwritten(policy, probe, verb)
    return found[0] if found else ""


def _who(rule: Rule, probe: Probe) -> str:
    parts = []
    if rule.users:
        parts.append("users " + ", ".join(rule.users))
    if rule.groups:
        parts.append("groups " + ", ".join(rule.groups))
    if rule.namespaces and probe.namespaced:
        parts.append("namespaces " + ", ".join(rule.namespaces))
    return f" for {'; '.join(parts)}" if parts else ""


def unread(policy: Policy) -> list[str]:
    """What of the policy this reader could not read (G528): each key `audit.k8s.io/v1` does not define. The log it
    wrote cannot support a verdict, because what such a rule matched is not known."""
    return sorted(set(policy.unknown))


def notes(policy: Policy) -> list[str]:
    """What the policy sets that changes nothing this reader reads, said so that it is not left to be wondered at."""
    if not policy.managed_fields_omitted:
        return []
    where = ", ".join(policy.managed_fields_omitted[:5]) + (", ..." if len(policy.managed_fields_omitted) > 5 else "")
    return [
        f"omitManagedFields is set ({where}): it leaves metadata.managedFields out of request and response bodies, "
        "and no check here reads a body, so nothing the verdict relies on is lost to it"
    ]


def _rule_takes(
    rule: Rule, user: str, groups: tuple[str, ...], verb: str, ns: str, group: str, resource: str, sub: str, name: str
) -> bool:
    """Whether the rule matches this one resource request: `ruleMatches` and `ruleMatchesResource` of
    k8s.io/apiserver/pkg/audit/policy/checker.go, read for one request rather than a kind of request."""
    if rule.users and user not in rule.users:
        return False
    if rule.groups and not set(rule.groups) & set(groups):
        return False
    if rule.verbs and verb not in rule.verbs:
        return False
    if rule.non_resource:
        return False  # a rule of non-resource URLs only does not match a resource request
    if rule.namespaces and ns not in rule.namespaces:
        return False
    if not rule.resources:
        return True
    combined = f"{resource}/{sub}" if sub else resource
    for g, names, objects in rule.resources:
        if g != group:
            continue
        if not names:
            return True
        if objects and name not in objects:
            continue
        for n in names:
            if n in {combined, "*"} or (sub and n == f"*/{sub}") or (n.endswith("/*") and n[:-2] == resource):
                return True
    return False


def written(
    policy: Policy,
    user: str,
    groups: tuple[str, ...],
    verb: str,
    ns: str,
    group: str,
    resource: str,
    sub: str,
    name: str,
) -> tuple[str, frozenset[str], int | None]:
    """(level, stages left out, the rule's index) at which ``policy`` writes this request; level None, and index
    None, when no rule matches it (G552)."""
    for rule in policy.rules:
        if _rule_takes(rule, user, groups, verb, ns, group, resource, sub, name):
            return rule.level, rule.omitted, rule.index
    return "None", policy.omitted, None


def contradicted(policy: Policy, shapes: dict[Any, int], dropped: int = 0) -> list[str]:
    """Where the log says ``policy`` is not the policy that wrote it (Fable FP-7, G552): a request written that the
    policy writes nothing for, written at a stage it leaves out, or at a level it does not give. A policy that is not
    the one the cluster ran cannot say what the log leaves out, so the reading of what is absent rests on nothing.
    One line per rule and what it says, with how many lines of the log contradict it and one of them."""
    found: dict[tuple[str, str], list[Any]] = {}
    for (level, stage, user, groups, verb, ns, group, resource, sub, name), count in shapes.items():
        expect, omitted, index = written(policy, user, groups, verb, ns, group, resource, sub, name)
        rule = f"rule {index}" if index is not None else "no rule"
        if expect == "None":
            why = f"{rule} writes nothing for such a request"
        elif stage in omitted:
            why = f"{rule} leaves out the {stage} stage"
        elif level != expect:
            why = f"{rule} writes it at {expect}, and the log holds it at {level}"
        else:
            continue
        what = f"{verb} {group + '/' if group else ''}{resource}{'/' + sub if sub else ''} by {user or '(no user)'}"
        seen = found.setdefault((rule, why), [0, what])
        seen[0] += count
    out = [
        f"is not the one that wrote the log: {why} -- {n:,} line(s), such as {what}"
        for (_, why), (n, what) in sorted(found.items())
    ]
    if dropped:
        out.append(
            f"was held against {len(shapes):,} kinds of request in the log, and {dropped:,} line(s) of further kinds "
            "were not compared"
        )
    return out if found else []


def apply(policy: Policy, log: Any) -> None:
    """Set what ``policy`` says about the audit log ``log`` (a `runtime.Log`): the requests it leaves unwritten, what
    of it this reader could not read, where the log contradicts it (G552), and its notes."""
    log.blind = blind(policy)
    log.policy_unread = unread(policy) + contradicted(policy, log.shapes, log.shapes_dropped)
    log.policy_notes = notes(policy)
