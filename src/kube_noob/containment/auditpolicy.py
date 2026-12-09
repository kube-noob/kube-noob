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

from kube_noob.errors import ConfigError

API_VERSIONS = frozenset({"audit.k8s.io/v1"})
#: A request is written if any of these stages is left: exec is written at ResponseStarted and may never complete.
_STAGES = frozenset({"RequestReceived", "ResponseStarted", "ResponseComplete"})
_LEVELS = frozenset({"None", "Metadata", "Request", "RequestResponse"})


@dataclass(frozen=True)
class Probe:
    what: str
    verbs: tuple[str, ...]
    group: str
    resource: str
    namespaced: bool = True


#: The requests the containment verdict relies on the log to show (runtime.py `_entering`, `_reached`, `_touches`).
PROBES: tuple[Probe, ...] = (
    # A WebSocket exec is a GET; a SPDY one is a POST, audited as create.
    Probe("a command run in a pod (pods/exec)", ("create", "get"), "", "pods/exec"),
    Probe("a terminal attached to a pod (pods/attach)", ("create", "get"), "", "pods/attach"),
    Probe("an ephemeral container added to a pod", ("update", "patch"), "", "pods/ephemeralcontainers"),
    Probe("the kubelet's API (nodes/proxy)", ("get", "create"), "", "nodes/proxy", namespaced=False),
    Probe("a token minted for a ServiceAccount", ("create",), "", "serviceaccounts/token"),
    Probe("a pod created", ("create",), "", "pods"),
    Probe("a workload changed", ("create", "update", "patch"), "apps", "deployments"),
    Probe("a RoleBinding written", ("create", "update", "patch"), "rbac.authorization.k8s.io", "rolebindings"),
    Probe(
        "a ClusterRoleBinding written",
        ("create", "update", "patch"),
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        namespaced=False,
    ),
    Probe(
        "a certificate approved",
        ("update", "patch"),
        "certificates.k8s.io",
        "certificatesigningrequests/approval",
        namespaced=False,
    ),
    Probe(
        "an APIService written",
        ("create", "update", "patch", "delete"),
        "apiregistration.k8s.io",
        "apiservices",
        namespaced=False,
    ),
    Probe(
        "a NetworkPolicy written or deleted",
        ("create", "update", "patch", "delete"),
        "networking.k8s.io",
        "networkpolicies",
    ),
)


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
    for i, r in enumerate(raw):
        if not isinstance(r, dict) or r.get("level") not in _LEVELS:
            raise ConfigError(f"audit policy: rule {i} has no level of None, Metadata, Request or RequestResponse")
        resources: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = []
        for g in r.get("resources") or []:
            if not isinstance(g, dict):
                raise ConfigError(f"audit policy: rule {i} resources holds something that is not a group")
            group = g.get("group", "")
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
    return Policy(tuple(rules), policy_omit)


def load(text: str) -> Policy:
    from kube_noob.yamlio import load_documents

    try:
        docs = load_documents(text)
    except Exception as exc:
        raise ConfigError(f"audit policy: not readable as YAML or JSON ({exc})") from exc
    if len(docs) != 1:
        raise ConfigError(f"audit policy: expected one document, found {len(docs)}")
    if docs[0].duplicate_keys:
        raise ConfigError("audit policy: a key is given twice")
    return parse(docs[0].data)


def _resource_matches(rule: Rule, probe: Probe) -> bool:
    """Whether the rule matches some request of this kind (`ruleMatchesResource`). A namespaced probe stands for
    every namespace, so a rule listing namespaces matches some of them; a cluster-scoped request's namespace is
    empty."""
    if rule.namespaces and not probe.namespaced and "" not in rule.namespaces:
        return False
    if not rule.resources:
        return True
    base, _, sub = probe.resource.partition("/")
    for group, names, _object_names in rule.resources:
        if group not in {probe.group, "*"}:
            continue
        if not names:
            return True
        for name in names:
            if name in {probe.resource, "*"} or (sub and name == f"*/{sub}") or name == f"{base}/*":
                return True
    return False


def _narrowed(rule: Rule, probe: Probe) -> bool:
    """Whether the rule matches only some requests of this kind: some users, groups, namespaces or named objects."""
    base, _, sub = probe.resource.partition("/")
    entries = [
        object_names
        for group, names, object_names in rule.resources
        if group in {probe.group, "*"}
        and (not names or any(n in {probe.resource, "*", f"{base}/*"} or (sub and n == f"*/{sub}") for n in names))
    ]
    named = bool(entries) and all(entries)
    return bool(rule.users or rule.groups or (rule.namespaces and probe.namespaced) or named)


def blind(policy: Policy) -> list[str]:
    """Each request the verdict relies on that this policy leaves unwritten for somebody, and the rule that does."""
    out: list[str] = []
    for probe in PROBES:
        for verb in probe.verbs:
            decided = False
            for rule in policy.rules:
                if rule.non_resource or (rule.verbs and verb not in rule.verbs) or not _resource_matches(rule, probe):
                    continue
                silent = rule.level == "None" or rule.omitted >= _STAGES
                if silent:
                    who = _who(rule, probe)
                    out.append(f"{probe.what}, {verb}: rule {rule.index} writes nothing{who}")
                if not _narrowed(rule, probe):
                    decided = True
                    break
            if not decided:
                out.append(
                    f"{probe.what}, {verb}: no rule matches every such request, and one no rule matches is not written"
                )
    return sorted(set(out))


def _who(rule: Rule, probe: Probe) -> str:
    parts = []
    if rule.users:
        parts.append("users " + ", ".join(rule.users))
    if rule.groups:
        parts.append("groups " + ", ".join(rule.groups))
    if rule.namespaces and probe.namespaced:
        parts.append("namespaces " + ", ".join(rule.namespaces))
    return f" for {'; '.join(parts)}" if parts else ""
