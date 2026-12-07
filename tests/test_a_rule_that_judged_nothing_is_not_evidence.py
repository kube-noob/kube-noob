"""A rule that judged nothing is not evidence that a control is satisfied (G456).

A rule counted as "evaluated and clean" whenever an object of its kind was in the input, whether or not that object
was one it judges. KN-N010 judges the ingress-nginx controller's ConfigMap, so one ordinary ConfigMap made the OSCAL
document say SI-2 (flaw remediation) is satisfied. Each case here is measured on the OSCAL document itself.
"""

from __future__ import annotations

import pytest

from kube_noob.audit.engine import analyze
from kube_noob.audit.model import Report
from kube_noob.oscal import _is_absent_subject, assessment_results

RBAC = "rbac.authorization.k8s.io/v1"
IMAGE = "registry.example.com/a/b@sha256:" + "a" * 64
OPENSHIFT = "openshift"


def _obj(api: str, kind: str, body: str = "", meta: str = "{name: a, namespace: prod}") -> str:
    return f"apiVersion: {api}\nkind: {kind}\nmetadata: {meta}\n{body}\n"


def _configmap(body: str, meta: str = "{name: a, namespace: prod}") -> str:
    return _obj("v1", "ConfigMap", body, meta)


def _ingress(spec: str, meta: str = "{name: a, namespace: prod}") -> str:
    return _obj("networking.k8s.io/v1", "Ingress", f"spec: {spec}", meta)


def _policy(spec: str, ns: str = "prod") -> str:
    return _obj("networking.k8s.io/v1", "NetworkPolicy", f"spec: {spec}", f"{{name: a, namespace: {ns}}}")


def _pod(spec: str, ns: str = "prod") -> str:
    return _obj("v1", "Pod", f"spec: {spec}", f"{{name: p, namespace: {ns}, labels: {{app: a}}}}")


def _apiserver(audit: str) -> str:
    return _obj("config.openshift.io/v1", "APIServer", f"spec: {{audit: {audit}}}", "{name: cluster}")


def _audit(text: str, platform: str = "kubernetes") -> Report:
    return analyze(text, platform=platform, version="4.20" if platform == OPENSHIFT else None)


def _states(report: Report) -> dict[str, str]:
    """Control objective -> `satisfied` or `not-satisfied`, read where a GRC tool reads it."""
    result = assessment_results(report.as_dict())["assessment-results"]["results"][0]
    return {f["target"]["target-id"]: f["target"]["status"]["state"] for f in result.get("findings") or []}


def _satisfied(report: Report) -> set[str]:
    return {cid.removesuffix("_obj") for cid, state in _states(report).items() if state == "satisfied"}


CONFIGMAP = _configmap("data: {k: v}")
TRAEFIK = _ingress("{ingressClassName: traefik, tls: [{hosts: [a]}]}")
EGRESS_ONLY = _policy("{podSelector: {}, policyTypes: [Egress], egress: []}")
CONTAINER = f"{{containers: [{{name: c, image: {IMAGE}}}]}}"

# (what is in the input, the rule that judged nothing of it, the objectives it alone made `satisfied`, platform)
UNJUDGED = [
    pytest.param(CONFIGMAP, "KN-N010", {"si-2"}, "kubernetes", id="a ConfigMap that is not ingress-nginx's"),
    pytest.param(_configmap(""), "KN-N010", {"si-2"}, "kubernetes", id="an empty ConfigMap"),
    pytest.param(TRAEFIK, "KN-N009", {"si-2", "si-10", "sc-7"}, "kubernetes", id="another controller's Ingress"),
    pytest.param(TRAEFIK, "KN-N011", {"si-2", "si-10"}, "kubernetes", id="another controller's Ingress paths"),
    pytest.param(
        _ingress("{tls: [{hosts: [a]}]}"), "KN-N011", {"si-2", "si-10", "sc-7"}, OPENSHIFT, id="an OpenShift Ingress"
    ),
    pytest.param(
        _obj("v1", "PersistentVolume", "spec: {nfs: {server: a, path: /x}}", "{name: a}"),
        "KN-ST006",
        {"si-2", "si-10"},
        "kubernetes",
        id="an NFS PersistentVolume",
    ),
    pytest.param(
        EGRESS_ONLY, "KN-N007", {"sc-7", "sc-7.5", "ac-4"}, "kubernetes", id="a NetworkPolicy that says no ingress"
    ),
    pytest.param(
        _obj("example.com/v1", "Widget", "spec: {a: 1}"),
        "KN-V005",
        {"sa-22"},
        "kubernetes",
        id="a kind of an API group whose removals are not tracked",
    ),
    pytest.param(
        _obj("example.com/v1", "Widget", "spec: {a: 1}"),
        "KN-V006",
        {"sa-22"},
        "kubernetes",
        id="the same, deprecations",
    ),
    pytest.param(
        _obj(
            RBAC,
            "ClusterRoleBinding",
            f"roleRef: {{apiGroup: {RBAC.split('/', maxsplit=1)[0]}, kind: ClusterRole, name: view}}\n"
            "subjects: [{kind: User, name: alice}]",
            '{name: "system:discovery"}',
        ),
        "KN-S028",
        {"ac-14"},
        "kubernetes",
        id="only the cluster's own bindings",
    ),
    pytest.param(
        _pod("{containers: []}"), "KN-S001", {"sc-39", "ia-5.7", "si-2", "si-10"}, "kubernetes", id="no container"
    ),
    pytest.param(_pod("{}"), "KN-S013", {"ia-5.7", "sc-28", "sc-6", "cp-10"}, "kubernetes", id="an empty pod spec"),
    pytest.param(
        _obj(
            "apps/v1",
            "Deployment",
            "spec: {replicas: 2, selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {}}}",
        ),
        "KN-C003",
        {"sc-5", "sc-39"},
        "kubernetes",
        id="a Deployment with no container",
    ),
]

# The object IS what the rule reads, and what it needed there could not be read or decided: a gap, never a pass.
UNDECIDABLE = [
    pytest.param(_configmap("data: [a, b]"), "KN-S026", {"ia-5.7", "sc-28", "si-2"}, "kubernetes", id="data is a list"),
    pytest.param(
        _configmap("data: hello"), "KN-S026", {"ia-5.7", "sc-28", "si-2"}, "kubernetes", id="data is a string"
    ),
    pytest.param(
        _configmap("binaryData: {k: cGFzc3dvcmQ9aHVudGVyMg==}"),
        "KN-S026",
        {"ia-5.7", "sc-28"},
        "kubernetes",
        id="binaryData is not decoded",
    ),
    pytest.param(
        _configmap("binaryData: [a]"), "KN-S026", {"ia-5.7", "sc-28"}, "kubernetes", id="binaryData is a list"
    ),
    pytest.param(
        _obj("v1", "Secret", "type: kubernetes.io/service-account-token\nstringData: {token: abcd}"),
        "KN-S018",
        {"ia-5.7", "sc-28"},
        "kubernetes",
        id="a token Secret KN-S027 reports instead",
    ),
    pytest.param(
        _obj("storage.k8s.io/v1", "StorageClass", "provisioner: example.com/x", "{name: a}"),
        "KN-ST003",
        {"sc-36"},
        "kubernetes",
        id="a provisioner of unknown topology",
    ),
    pytest.param(
        _obj(RBAC, "ClusterRole", "aggregationRule: {clusterRoleSelectors: []}\nrules: []", "{name: a}"),
        "KN-S017",
        {"ac-5"},
        "kubernetes",
        id="an aggregated ClusterRole",
    ),
    pytest.param(
        _obj(RBAC, "ClusterRole", "rules: {verbs: ['*']}", "{name: a}"), "KN-S017", {"ac-5"}, "kubernetes", id="rules"
    ),
    pytest.param(
        _policy("{podSelector: {}, policyTypes: [Ingress], ingress: {from: []}}"),
        "KN-N007",
        {"sc-7", "sc-7.5", "ac-4"},
        "kubernetes",
        id="ingress is a mapping",
    ),
    pytest.param(
        _obj("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", "webhooks: {a: b}", "{name: a}"),
        "KN-S030",
        {"si-7"},
        "kubernetes",
        id="webhooks is a mapping",
    ),
    pytest.param(
        _obj(RBAC, "ClusterRoleBinding", "roleRef: {kind: ClusterRole, name: view}\nsubjects: hello", "{name: a}"),
        "KN-S028",
        {"ac-14"},
        "kubernetes",
        id="subjects is a string",
    ),
    pytest.param(_apiserver('"None"'), "KN-S035", {"au-2", "au-12"}, OPENSHIFT, id="audit is a string"),
    pytest.param(_apiserver("{profile: none}"), "KN-S035", {"au-2", "au-12"}, OPENSHIFT, id="profile is misspelt"),
    pytest.param(
        _apiserver("{profile: Default, customRules: x}"), "KN-S035", {"au-2", "au-12"}, OPENSHIFT, id="customRules"
    ),
    pytest.param(
        _apiserver("{customRules: [{group: g, profile: none}]}"),
        "KN-S035",
        {"au-2", "au-12"},
        OPENSHIFT,
        id="a custom rule's profile is misspelt",
    ),
]

# The controls for the two lists above: the rule's object is there and fine, so the objective stays satisfied.
JUDGED = [
    pytest.param(
        _configmap('data: {allow-snippet-annotations: "false"}'), "KN-N010", {"si-2"}, "kubernetes", id="keys"
    ),
    pytest.param(
        _configmap("data: {k: v}", "{name: a, labels: {app.kubernetes.io/name: ingress-nginx}}"),
        "KN-N010",
        {"si-2"},
        "kubernetes",
        id="the label",
    ),
    pytest.param(CONFIGMAP, "KN-S026", {"ia-5.7", "sc-28"}, "kubernetes", id="a ConfigMap read for credentials"),
    pytest.param(
        _ingress("{ingressClassName: nginx, tls: [{hosts: [a]}]}"),
        "KN-N009",
        {"si-2", "si-10", "sc-7"},
        "kubernetes",
        id="an ingress-nginx Ingress",
    ),
    pytest.param(
        TRAEFIK + "---\n" + _ingress("{ingressClassName: nginx, tls: [{hosts: [a]}]}", "{name: b, namespace: prod}"),
        "KN-N011",
        {"si-2", "si-10", "sc-7"},
        "kubernetes",
        id="one Ingress of each",
    ),
    pytest.param(
        _ingress("{tls: [{hosts: [a]}]}"), "KN-N009", {"si-2", "si-10", "sc-7"}, "kubernetes", id="an unclassed Ingress"
    ),
    pytest.param(
        _obj("v1", "PersistentVolume", "spec: {local: {path: /x}}", "{name: a}"),
        "KN-ST006",
        {"si-2", "si-10"},
        "kubernetes",
        id="a local PersistentVolume",
    ),
    pytest.param(
        _obj("v1", "PersistentVolume", "spec: {csi: {driver: nfs.csi.k8s.io, volumeHandle: a}}", "{name: a}"),
        "KN-ST006",
        {"si-2", "si-10"},
        "kubernetes",
        id="a PersistentVolume of a driver with a published CVE",
    ),
    pytest.param(
        _policy("{podSelector: {}, policyTypes: [Ingress]}"),
        "KN-N007",
        {"sc-7", "sc-7.5", "ac-4"},
        "kubernetes",
        id="a deny-all NetworkPolicy",
    ),
    pytest.param(
        EGRESS_ONLY + "---\n" + _policy("{podSelector: {}, policyTypes: [Ingress]}", "other"),
        "KN-N007",
        {"sc-7", "sc-7.5", "ac-4"},
        "kubernetes",
        id="one policy of each direction",
    ),
    pytest.param(
        _obj(
            "storage.k8s.io/v1",
            "StorageClass",
            "provisioner: ebs.csi.aws.com\nvolumeBindingMode: WaitForFirstConsumer",
            "{name: a}",
        ),
        "KN-ST003",
        {"sc-36"},
        "kubernetes",
        id="a zonal class that waits",
    ),
    pytest.param(
        _obj(
            "storage.k8s.io/v1",
            "StorageClass",
            "provisioner: example.com/x\nvolumeBindingMode: WaitForFirstConsumer",
            "{name: a}",
        ),
        "KN-ST003",
        {"sc-36"},
        "kubernetes",
        id="an unknown class that waits",
    ),
    pytest.param(
        _obj(RBAC, "Role", "rules: [{apiGroups: [''], resources: [pods], verbs: [get]}]"),
        "KN-S017",
        {"ac-5"},
        "kubernetes",
        id="a Role",
    ),
    pytest.param(_apiserver("{profile: Default}"), "KN-S035", {"au-2", "au-12"}, OPENSHIFT, id="the default profile"),
    pytest.param(_apiserver("{}"), "KN-S035", {"au-2", "au-12"}, OPENSHIFT, id="an empty audit block"),
    pytest.param(
        _obj("apiregistration.k8s.io/v1", "APIService", "spec: {group: apps, version: v1}", "{name: v1.apps}"),
        "KN-V006",
        {"sa-22"},
        "kubernetes",
        id="an API tracked only because a version of it was removed",
    ),
    pytest.param(_obj("v1", "ServiceAccount"), "KN-V005", {"sa-22"}, "kubernetes", id="a tracked API"),
    pytest.param(
        _obj("v1", "ServiceAccount") + "---\n" + _obj("example.com/v1", "Widget", "spec: {a: 1}"),
        "KN-V005",
        {"sa-22"},
        "kubernetes",
        id="a tracked API beside an untracked one",
    ),
    pytest.param(_pod(CONTAINER), "KN-S001", {"si-2", "si-10", "ia-5.7"}, "kubernetes", id="a container"),
]


@pytest.mark.parametrize(("text", "rule", "controls", "platform"), UNJUDGED + UNDECIDABLE)
def test_no_objective_is_satisfied_by_a_rule_that_judged_nothing(
    text: str, rule: str, controls: set[str], platform: str
) -> None:
    report = _audit(text, platform)
    assert not controls & _satisfied(report)
    assert rule not in report.evaluated_rules
    assert rule in report.not_evaluated


@pytest.mark.parametrize(("text", "rule", "controls", "platform"), JUDGED)
def test_an_objective_whose_rules_read_the_object_stays_satisfied(
    text: str, rule: str, controls: set[str], platform: str
) -> None:
    report = _audit(text, platform)
    assert controls <= _satisfied(report)
    assert rule in report.evaluated_rules


@pytest.mark.parametrize(("text", "rule", "controls", "platform"), UNJUDGED)
def test_an_object_outside_a_rules_question_is_scope_and_not_a_gap(
    text: str, rule: str, controls: set[str], platform: str
) -> None:
    """G335's discrimination: a reason that reads as a gap would take the objective from the rules that DID judge."""
    report = _audit(text, platform)
    assert _is_absent_subject(report.not_evaluated[rule])
    assert "verdict" not in report.as_dict()["summary"], "nothing went unread, so the score stands"


@pytest.mark.parametrize(("text", "rule", "controls", "platform"), UNDECIDABLE)
def test_an_object_a_rule_could_not_read_is_a_gap_and_not_scope(
    text: str, rule: str, controls: set[str], platform: str
) -> None:
    assert not _is_absent_subject(_audit(text, platform).not_evaluated[rule])


def test_a_configmap_beside_a_pod_does_not_withdraw_what_the_pod_showed() -> None:
    assert "si-2" in _satisfied(_audit(_pod(CONTAINER) + "---\n" + CONFIGMAP))


def test_one_unreadable_configmap_does_not_hide_a_credential_in_another() -> None:
    bad = _configmap("data: {password: hunter2}", "{name: b, namespace: prod}")
    for text in (_configmap("data: [a]") + "---\n" + bad, bad + "---\n" + _configmap("binaryData: {k: aGk=}")):
        report = _audit(text)
        assert "KN-S026" in {f.rule_id for f in report.findings}
        assert "KN-S026" in report.partly_evaluated
        assert _states(report)["ia-5.7_obj"] == "not-satisfied"


def test_an_ingress_nginx_image_whose_release_is_not_stated_is_not_shown_fixed() -> None:
    image = "registry.k8s.io/ingress-nginx/controller@sha256:" + "a" * 64
    report = _audit(_pod(f"{{containers: [{{name: c, image: {image}}}]}}"))
    assert "KN-S024" in report.not_evaluated
    assert "si-2" not in _satisfied(report)


def test_a_policy_in_a_namespace_with_no_pod_judges_no_pod() -> None:
    text = _policy("{podSelector: {matchLabels: {app: x}}, policyTypes: [Ingress, Egress]}", "empty")
    report = _audit(text + "---\n" + _pod(CONTAINER))
    assert _is_absent_subject(report.not_evaluated["KN-N012"])


def test_a_policy_that_governs_a_pod_is_judged() -> None:
    allow = "egress: [{ports: [{protocol: UDP, port: 53}]}]"
    for selector in ("{}", "{matchLabels: {app: a}}"):
        text = _policy(f"{{podSelector: {selector}, policyTypes: [Egress], {allow}}}")
        report = _audit(text + "---\n" + _pod(CONTAINER))
        assert {"KN-N012", "KN-N013"} <= set(report.evaluated_rules)


def test_a_namespace_the_platform_owns_is_not_judged_for_its_pod_security_level() -> None:
    owned, level = "{name: kube-system}", "{name: p, labels: {pod-security.kubernetes.io/enforce: restricted}}"
    assert "KN-S032" in _audit(_obj("v1", "Namespace", "", owned)).not_evaluated
    assert "KN-S032" in _audit(_obj("v1", "Namespace", "", "{name: p}"), OPENSHIFT).not_evaluated
    assert "KN-S032" in _audit(_obj("v1", "Namespace", "", level)).evaluated_rules


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (_obj("storage.k8s.io/v1", "StorageClass", "provisioner: ebs.csi.aws.com", "{name: a}"), "KN-ST004"),
    ],
)
def test_the_other_rules_about_one_variety_of_a_kind_say_so_too(text: str, rule: str) -> None:
    report = _audit(text)
    assert _is_absent_subject(report.not_evaluated[rule])
    assert rule not in report.evaluated_rules


def test_a_hop_another_rule_read_still_holds_beside_a_rule_about_another_controller() -> None:
    from kube_noob.learn import mechanism

    lesson, want = mechanism.lessons()["mech-net-request-to-pod"], {"KN-N009", "KN-N011"}
    edge = next(s for s in lesson["steps"] if want <= set(s.get("rules") or ()))
    report = _audit(TRAEFIK).as_dict()
    assert want <= set(report["notEvaluated"])
    assert mechanism.walk({**lesson, "steps": [edge]}, report)["verdict"] == "complete"
    alone = {**edge, "rules": sorted(want)}
    assert mechanism.walk({**lesson, "steps": [alone]}, report)["verdict"] == "stopped", "no rule read this hop"
