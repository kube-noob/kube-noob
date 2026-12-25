"""Two admission-side runtime guardrails, written as files a person reviews and applies (G540).

`posture tripwires --tamper-guard --break-glass-group GROUP` writes a ValidatingAdmissionPolicy with its binding, and
the Kyverno ValidatingPolicy that carries the same CEL (as `policy generate` writes both), that refuse UPDATE and
DELETE of what the runtime evidence rests on: the Falco and Tetragon DaemonSets the input holds and the ConfigMaps they
mount, every TracingPolicy and TracingPolicyNamespaced, OpenShift's audit configuration (`APIServer` `spec.audit`),
the sensors' namespaces (DELETE), and the Kyverno policies kube-noob generated -- to anyone outside the one group
named. Validation actions `[Audit, Warn]` and `failurePolicy: Ignore` unless `--guard-enforce` asks for `[Deny]` and
`Fail`, the same opt-in `policy generate --mode enforce` and `tripwires --enforce-mode enforce` have.

`posture tripwires --exec-gate --break-glass-group GROUP` lists who holds the verbs that open `pods/exec`,
`pods/attach` and `pods/portforward` in the reviewed namespaces (RBAC in the input, the built-in roles by their
documented rules), and writes a Role and RoleBinding per namespace that give them to the named group alone. It writes
no admission policy on CONNECT: whether a ValidatingAdmissionPolicy is consulted for CONNECT was not established from
anything kube-noob carries (the vendored Kubernetes 1.35 OpenAPI has its descriptions removed, and the knowledge base
says nothing of it), so a policy that might never be consulted is not written as a control. The webhook's own
`admission.SKIP_OPERATIONS` still skips CONNECT; this does not change it.

Nothing here applies an object or contacts a cluster: every function returns a plan and text. Every name from the
input that reaches a CEL string or a document is a plain Kubernetes name, or it is listed and left out.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from kube_noob import attack_paths as ap
from kube_noob import sanitize
from kube_noob.containment import tripwires
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.grants import core_group, resource_matches

TAMPER_SCHEMA = "kube-noob/tamper-guard v1"
EXEC_SCHEMA = "kube-noob/exec-gate v1"
GUARD_NAME = "kube-noob-sensor-tamper-guard"
GATE_NAME = "kube-noob-exec-break-glass"
MANAGED = {"app.kubernetes.io/managed-by": "kube-noob"}
#: A group name kube-noob writes into a CEL string literal and an RBAC subject: no quote, backslash, space or line
#: break can reach either. An identity provider's group with other characters is refused, not escaped.
_GROUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/=-]{0,252}\Z")
#: The image repositories (last path component, tag and digest stripped) of the sensors this guard protects.
FALCO_IMAGES = frozenset({"falco", "falco-no-driver", "falco-distroless"})
TETRAGON_IMAGES = frozenset({"tetragon"})
#: The ConfigMap every namespace gets from the root CA publisher, which rewrites it: never guarded.
_ROOT_CA = "kube-root-ca.crt"
SUBRESOURCES = ("pods/exec", "pods/attach", "pods/portforward")
NOT_APPLIED = (
    "NOTHING HERE HAS BEEN APPLIED. kube-noob never applies an object and never contacts a cluster.\n"
    "Review it, then apply it yourself (kubectl apply -f FILE, or oc apply)."
)


def check_group(group: str | None) -> str:
    """The break-glass group, or ConfigError: one is required, and it must be a plain name."""
    if not group:
        raise ConfigError("--break-glass-group GROUP is required: the one group that may still change what is guarded")
    if not _GROUP.match(group):
        raise ConfigError(
            f"--break-glass-group {tripwires._safe(group)} is not a plain group name "
            "(letters, digits and . _ : @ / = -)"
        )
    return group


def _image_name(image: Any) -> str:
    text = str(image or "").split("@", 1)[0]
    last = text.rsplit("/", 1)[-1]
    return last.split(":", 1)[0]


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _pod(ds: dict[str, Any]) -> dict[str, Any]:
    return _dict(_dict(_dict(ds.get("spec")).get("template")).get("spec"))


def _sensor_of(ds: dict[str, Any]) -> str | None:
    pod = _pod(ds)
    containers = pod.get("containers")
    names = (
        {_image_name(c.get("image")) for c in containers if isinstance(c, dict)}
        if isinstance(containers, list)
        else set()
    )
    if names & FALCO_IMAGES:
        return "falco"
    if names & TETRAGON_IMAGES:
        return "tetragon"
    return None


def _config_maps(ds: dict[str, Any]) -> list[str]:
    out: list[str] = []
    volumes = _pod(ds).get("volumes")
    for v in volumes if isinstance(volumes, list) else []:
        if not isinstance(v, dict):
            continue
        cm = v.get("configMap")
        if isinstance(cm, dict) and isinstance(cm.get("name"), str):
            out.append(cm["name"])
        proj = v.get("projected")
        for src in (proj.get("sources") or []) if isinstance(proj, dict) else []:
            cm = src.get("configMap") if isinstance(src, dict) else None
            if isinstance(cm, dict) and isinstance(cm.get("name"), str):
                out.append(cm["name"])
    return out


def _cel_list(values: list[str]) -> str:
    return "[" + ", ".join(f"'{v}'" for v in values) + "]"


def _variables(group: str, protected: dict[str, list[str]]) -> list[dict[str, str]]:
    target = "variables.target"
    labels = f"(has({target}.metadata.labels) ? {target}.metadata.labels : {{}})"
    audit = "(has({o}.spec) && has({o}.spec.audit) ? {o}.spec.audit : {{}})"
    resource = "request.resource.resource"
    return [
        {"name": "target", "expression": "request.operation == 'DELETE' ? oldObject : object"},
        {
            "name": "breakGlass",
            "expression": f"has(request.userInfo.groups) && request.userInfo.groups.exists(g, g == '{group}')",
        },
        {
            "name": "key",
            "expression": f"(has({target}.metadata.namespace) ? {target}.metadata.namespace : '') + '/' + "
            f"{target}.metadata.name",
        },
        {
            "name": "guarded",
            "expression": (
                f"{resource} == 'daemonsets' ? variables.key in {_cel_list(protected['daemonsets'])} : "
                f"{resource} == 'configmaps' ? variables.key in {_cel_list(protected['configmaps'])} : "
                f"{resource} == 'namespaces' ? request.operation == 'DELETE' : "
                f"{resource} == 'tracingpolicies' || {resource} == 'tracingpoliciesnamespaced' ? true : "
                f"{resource} == 'apiservers' ? (request.operation == 'DELETE' || "
                f"{audit.format(o='object')} != {audit.format(o='oldObject')}) : "
                f"{resource} == 'validatingpolicies' ? ('app.kubernetes.io/managed-by' in {labels} && "
                f"{labels}['app.kubernetes.io/managed-by'] == 'kube-noob') : false"
            ),
        },
    ]


def _resource_rules(protected: dict[str, list[str]]) -> list[dict[str, Any]]:
    def names(keys: list[str]) -> list[str]:
        return sorted({k.rsplit("/", 1)[1] for k in keys})

    write = ["UPDATE", "DELETE"]
    rules: list[dict[str, Any]] = []
    if protected["daemonsets"]:
        rules.append(
            {
                "apiGroups": ["apps"],
                "apiVersions": ["v1"],
                "operations": write,
                "resources": ["daemonsets"],
                "resourceNames": names(protected["daemonsets"]),
            }
        )
    if protected["configmaps"]:
        rules.append(
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": write,
                "resources": ["configmaps"],
                "resourceNames": names(protected["configmaps"]),
            }
        )
    if protected["namespaces"]:
        rules.append(
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["DELETE"],
                "resources": ["namespaces"],
                "resourceNames": list(protected["namespaces"]),
            }
        )
    rules += [
        {
            "apiGroups": ["cilium.io"],
            "apiVersions": ["*"],
            "operations": write,
            "resources": ["tracingpolicies", "tracingpoliciesnamespaced"],
        },
        {
            "apiGroups": ["config.openshift.io"],
            "apiVersions": ["v1"],
            "operations": write,
            "resources": ["apiservers"],
            "resourceNames": ["cluster"],
        },
        {
            "apiGroups": ["policies.kyverno.io"],
            "apiVersions": ["*"],
            "operations": write,
            "resources": ["validatingpolicies"],
        },
    ]
    return rules


#: What no admission policy here can guard, and what to do instead. Stated in the plan and the file every time.
NOT_COVERED = (
    "the API server's audit policy on a self-managed control plane (--audit-policy-file) is a file on the control "
    "plane's nodes, not an API object: no admission policy can guard it; watch the file on the node",
    "ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding objects, this guard's own included: the API server "
    "does not send admission configuration objects to admission policies or webhooks (k8s.io/apiserver "
    "IsExemptAdmissionConfigurationResource, read from its source, not verified offline here), so a rule on them would "
    "never be consulted; restrict update and delete on them with RBAC instead",
    "PATCH: admission has no PATCH operation; a patch reaches admission as UPDATE and is guarded as one",
    "a pod of a guarded DaemonSet deleted or evicted, a node cordoned or tainted so the sensor does not run there, "
    "and rules a sensor loads from its image or the node's disk rather than a ConfigMap",
)


def tamper_guard(docs: list[Any], group: str, *, enforce: bool = False) -> dict[str, Any]:
    """The tamper guard's plan: the objects it protects, the admission documents, and what it cannot cover."""
    group = check_group(group)
    data = [d for d in docs if isinstance(d, dict)]
    protected: dict[str, list[str]] = {"daemonsets": [], "configmaps": [], "namespaces": []}
    not_covered = [{"what": "", "reason": r} for r in NOT_COVERED]
    seen: set[str] = set()
    for ds in data:
        if ds.get("kind") != "DaemonSet":
            continue
        sensor = _sensor_of(ds)
        if sensor is None:
            continue
        seen.add(sensor)
        ns, name = ap._ns(ds), ap._name(ds)
        if not (tripwires._NAME.match(ns) and tripwires._NAME.match(name)):
            not_covered.append(
                {
                    "what": sensor,
                    "reason": f"a {sensor} DaemonSet whose namespace or name is not a plain Kubernetes name",
                }
            )
            continue
        protected["daemonsets"].append(f"{ns}/{name}")
        protected["namespaces"].append(ns)
        for cm in _config_maps(ds):
            if cm == _ROOT_CA:
                continue
            if tripwires._NAME.match(cm):
                protected["configmaps"].append(f"{ns}/{cm}")
            else:
                not_covered.append(
                    {"what": sensor, "reason": f"a ConfigMap {tripwires._safe(cm)} that is not plainly named"}
                )
    for sensor, title in (("falco", "Falco"), ("tetragon", "Tetragon")):
        if sensor not in seen:
            not_covered.append(
                {
                    "what": sensor,
                    "reason": f"no {title} DaemonSet in the input: its DaemonSet and the ConfigMaps holding its rules "
                    "are not guarded; give the export that holds it with -f",
                }
            )
    protected = {k: sorted(set(v)) for k, v in protected.items()}
    mode = "enforce" if enforce else "audit"
    actions = ["Deny"] if enforce else ["Audit", "Warn"]
    message = (
        f"kube-noob tamper guard: this object is what the runtime sensors or the audit configuration run from; only "
        f"members of group {group} may change or delete it"
    )
    annotations = {
        "kube-noob.io/generated-by": "kube-noob posture tripwires --tamper-guard",
        "kube-noob.io/break-glass-group": group,
        "kube-noob.io/mode": mode,
        "kube-noob.io/false-positive-risks": (
            "an upgrade of Falco or Tetragon (helm upgrade) by anyone outside the group; deleting a sensor's "
            "namespace, whose controller then deletes the DaemonSet and its ConfigMaps (refused under Deny, so the "
            "namespace stays Terminating); removing a TracingPolicyNamespaced kube-noob wrote (its rollback) outside "
            "the group"
        ),
        "kube-noob.io/rollback": f"kubectl delete validatingadmissionpolicybinding {GUARD_NAME} && kubectl delete "
        f"validatingadmissionpolicy {GUARD_NAME} (or the Kyverno ValidatingPolicy {GUARD_NAME})",
    }
    labels = {**MANAGED, "kube-noob.io/mode": mode}
    spec = {
        "matchConstraints": {"resourceRules": _resource_rules(protected)},
        "variables": _variables(group, protected),
        "validations": [{"expression": "variables.breakGlass || !variables.guarded", "message": message}],
    }
    vap = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": GUARD_NAME, "labels": dict(labels), "annotations": dict(annotations)},
        "spec": {"failurePolicy": "Fail" if enforce else "Ignore", **spec},
    }
    binding = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": GUARD_NAME, "labels": dict(labels)},
        "spec": {"policyName": GUARD_NAME, "validationActions": list(actions)},
    }
    kyverno = {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": {"name": GUARD_NAME, "labels": dict(labels), "annotations": dict(annotations)},
        "spec": {"validationActions": list(actions), "evaluation": {"background": {"enabled": False}}, **spec},
    }
    return {
        "schema": TAMPER_SCHEMA,
        "engine": "admission",
        "mode": mode,
        "breakGlassGroup": group,
        "protected": {
            **protected,
            "tracingpolicies": ["every TracingPolicy and TracingPolicyNamespaced"],
            "apiservers": ["config.openshift.io APIServer cluster: spec.audit, and its deletion"],
            "validatingpolicies": ["Kyverno ValidatingPolicy objects labelled app.kubernetes.io/managed-by=kube-noob"],
        },
        "documents": [vap, binding, kyverno],
        "notCovered": not_covered,
        "applied": False,
        "note": "written and never applied: kube-noob applies nothing and contacts no cluster",
    }


def _dump(documents: list[dict[str, Any]]) -> str:
    return "".join(
        "---\n" + yaml.dump(d, Dumper=tripwires._PolicyDumper, sort_keys=False, default_flow_style=False, width=4096)
        for d in documents
    )


def _parses_back(text: str, documents: list[dict[str, Any]]) -> None:
    """The file parses to exactly the generated documents, whatever a comment around them says (rt31 H1's guard)."""
    try:
        parsed = [d for d in sanitize.safe_load_all_bounded(text) if d is not None]
    except (yaml.YAMLError, sanitize.YamlTooDeep) as exc:
        why = sanitize.yaml_problem(exc)
        raise KubeNoobError(f"the generated file does not parse back, refused: {why}") from None
    if parsed != documents:
        raise KubeNoobError("the generated file does not hold exactly the generated documents, refused")


def render_tamper(plan: dict[str, Any]) -> str:
    c = tripwires._comment
    out = [
        c(
            "kube-noob tamper guard: admission policies that refuse UPDATE and DELETE of the runtime sensors' and the "
            "audit configuration's own objects.\n" + NOT_APPLIED + "\n"
            f"Mode: {plan['mode']}: "
            + (
                "validationActions [Deny], failurePolicy Fail: a request outside the group is refused."
                if plan["mode"] == "enforce"
                else "validationActions [Audit, Warn], failurePolicy Ignore: a request outside the group is warned "
                "about and recorded in the audit log, and goes through. Re-run with --guard-enforce to refuse it."
            )
            + f"\nBreak-glass group: {plan['breakGlassGroup']}.\n"
            "Two engines, the same CEL: apply the ValidatingAdmissionPolicy and its binding, or the Kyverno "
            "ValidatingPolicy, not both."
        ),
        *(c(f"Guarded {k}: {', '.join(v) or 'none'}.") for k, v in plan["protected"].items()),
        *(c(f"Not covered{' (' + n['what'] + ')' if n['what'] else ''}: {n['reason']}.") for n in plan["notCovered"]),
    ]
    text = "".join(out) + _dump(plan["documents"])
    _parses_back(text, plan["documents"])
    return text


# ------------------------------------------------------------------------------------- exec, attach, port-forward


def _verbs(rule: dict[str, Any], sub: str) -> list[str]:
    verbs = {str(v) for v in rule.get("verbs") or []} if isinstance(rule.get("verbs"), list) else set()
    groups = {str(g) for g in rule.get("apiGroups") or []} if isinstance(rule.get("apiGroups"), list) else set()
    res = {str(r) for r in rule.get("resources") or []} if isinstance(rule.get("resources"), list) else set()
    if not (core_group(groups) and resource_matches(res, sub)):
        return []
    out = ["create"] if verbs & {"create", "*"} else []
    if sub != "pods/portforward" and "get" in verbs and not out:
        out.append("get")
    return out


def _subject(s: Any) -> str:
    if not isinstance(s, dict):
        return "a subject that cannot be read"
    kind, name, ns = str(s.get("kind", "")), str(s.get("name", "")), s.get("namespace")
    return f"{kind}/{ns}/{name}" if kind == "ServiceAccount" and isinstance(ns, str) else f"{kind}/{name}"


def exec_gate(docs: list[Any], group: str) -> dict[str, Any]:
    """Who holds exec, attach and port-forward in the reviewed namespaces, and the break-glass Role and binding."""
    group = check_group(group)
    data = [d for d in docs if isinstance(d, dict)]
    inv = ap.Inventory.from_documents(data)
    namespaces = sorted({ap._ns(site.obj) for site in ap._sites(inv, owned=False)})
    refused = [ns for ns in namespaces if not tripwires._NAME.match(ns)]
    if refused:
        raise ConfigError(
            "exec gate refused: a reviewed namespace is not a plain Kubernetes name: "
            + ", ".join(tripwires._safe(n) for n in refused[:5])
        )
    if not namespaces:
        raise ConfigError("exec gate refused: the input holds no workload, so no namespace was reviewed")
    book = ap._role_book(inv)
    holders: list[dict[str, Any]] = []
    unknown: list[dict[str, str]] = []
    for b in inv.of("RoleBinding", "ClusterRoleBinding"):
        cluster = b.get("kind") == "ClusterRoleBinding"
        bns = None if cluster else ap._ns(b)
        if bns is not None and bns not in namespaces:
            continue
        ref = _dict(b.get("roleRef"))
        rname = str(ref.get("name") or "")
        role = f"Role/{bns}/{rname}" if ref.get("kind") == "Role" and not cluster else f"ClusterRole/{rname}"
        binding = f"{b.get('kind')}/{bns}/{ap._name(b)}" if bns else f"{b.get('kind')}/{ap._name(b)}"
        subjects = sorted(_subject(s) for s in (b.get("subjects") or [] if isinstance(b.get("subjects"), list) else []))
        rules = book.get(role)
        if rules is None or role in book.unreadable:
            unknown.append(
                {
                    "binding": binding,
                    "role": role,
                    "reason": f"{tripwires._safe(role)} is not in the input or cannot be read",
                }
            )
            continue
        for sub in SUBRESOURCES:
            verbs = sorted({v for rule in rules if isinstance(rule, dict) for v in _verbs(rule, sub)})
            for verb in verbs:
                holders.append(
                    {
                        "binding": binding,
                        "role": role,
                        "subjects": subjects,
                        "subresource": sub,
                        "verb": verb,
                        "scope": "every namespace" if cluster else bns,
                        **(
                            {"note": "get opens a shell over a WebSocket before Kubernetes 1.35 (G484)"}
                            if verb == "get"
                            else {}
                        ),
                    }
                )
    holders.sort(key=lambda h: (h["binding"], h["subresource"], h["verb"]))
    unknown.sort(key=lambda u: u["binding"])
    documents: list[dict[str, Any]] = []
    for ns in namespaces:
        documents.append(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": GATE_NAME, "namespace": ns, "labels": dict(MANAGED)},
                "rules": [
                    {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
                    {"apiGroups": [""], "resources": list(SUBRESOURCES), "verbs": ["create"]},
                ],
            }
        )
        documents.append(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": GATE_NAME, "namespace": ns, "labels": dict(MANAGED)},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": GATE_NAME},
                "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": group}],
            }
        )
    return {
        "schema": EXEC_SCHEMA,
        "engine": "rbac",
        "breakGlassGroup": group,
        "namespaces": namespaces,
        "holders": holders,
        "unknown": unknown,
        "connect": {
            "admission": "not generated",
            "reason": "whether a ValidatingAdmissionPolicy is consulted for the CONNECT operation on pods/exec, "
            "pods/attach and pods/portforward could not be established offline (the vendored Kubernetes 1.35 OpenAPI "
            "has its descriptions removed, and nothing else kube-noob carries says), so no admission policy is "
            "written; kube-noob's own webhook skips CONNECT (admission.SKIP_OPERATIONS), unchanged",
        },
        "documents": documents,
        "applied": False,
        "note": "written and never applied: kube-noob applies nothing and contacts no cluster. The holders' own "
        "bindings are not rewritten: remove the subresources from the roles they name, or bind a role without them",
    }


def render_exec(plan: dict[str, Any]) -> str:
    c = tripwires._comment
    safe = tripwires._safe
    out = [
        c(
            "kube-noob exec gate: who may run a command in, attach to, or port-forward to a pod in the reviewed "
            "namespaces, and a break-glass Role and RoleBinding that give those verbs to one group.\n" + NOT_APPLIED
        ),
        c(f"CONNECT: {plan['connect']['reason']}."),
        c(f"Reviewed namespaces: {', '.join(plan['namespaces'])}. Break-glass group: {plan['breakGlassGroup']}."),
        c(f"Holders ({len(plan['holders'])}); after applying the binding below, take these verbs away from each:"),
        *(
            c(
                f"  {safe(h['binding'])} -> {safe(h['role'])}: {h['verb']} {h['subresource']} in {safe(h['scope'])}, "
                f"for {', '.join(safe(s) for s in h['subjects']) or 'no subject'}"
                + (f" ({h['note']})" if h.get("note") else "")
            )
            for h in plan["holders"]
        ),
        *(c(f"  not known: {safe(u['binding'])} -> {safe(u['role'])}: {u['reason']}") for u in plan["unknown"]),
        c(plan["note"] + "."),
    ]
    text = "".join(out) + _dump(plan["documents"])
    _parses_back(text, plan["documents"])
    return text
