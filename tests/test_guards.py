"""`kube-noob posture guards` (G619): a security tool that is installed is not one that protects."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import guards
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects, load_documents


def run(*objects: Any, accept: Any = ()) -> dict[str, Any]:
    return guards.report([("x.yaml", documents_from_objects(list(objects)))], accept)


def titles(r: dict[str, Any]) -> str:
    return "\n".join(f["title"] for f in r["findings"])


def open_(r: dict[str, Any]) -> str:
    return "\n".join(x["what"] for x in r["notDetermined"])


def obj(api: str, kind: str, name: str = "p", ns: str | None = None, **more: Any) -> dict[str, Any]:
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name, **({"namespace": ns} if ns else {})}, **more}


def rule(**validate: Any) -> dict[str, Any]:
    return {"name": "r", "match": {}, "validate": {"message": "m", **validate}}


def cluster_policy(*rules: Any, **spec: Any) -> dict[str, Any]:
    return obj("kyverno.io/v1", "ClusterPolicy", spec={"rules": list(rules), **spec})


# -- does one policy block -------------------------------------------------------------------------

ENFORCE, AUDIT = {"failureAction": "Enforce"}, {"failureAction": "Audit"}
KINDS: list[tuple[str, dict[str, Any], bool | None]] = [
    ("nothing said", cluster_policy(rule()), False),
    ("spec enforce", cluster_policy(rule(), validationFailureAction="Enforce"), True),
    ("old spelling", cluster_policy(rule(), validationFailureAction="enforce"), True),
    ("rule wins over spec", cluster_policy(rule(**AUDIT), validationFailureAction="Enforce"), False),
    ("rule enforces", cluster_policy(rule(**ENFORCE)), True),
    ("one of two", cluster_policy(rule(**AUDIT), rule(**ENFORCE)), True),
    ("a word nobody knows", cluster_policy(rule(failureAction="Block")), None),
    ("not in admission", cluster_policy(rule(**ENFORCE), admission=False), False),
    (
        "enforced in one namespace",
        cluster_policy(rule(**AUDIT, failureActionOverrides=[{"action": "Enforce", "namespaces": ["a"]}])),
        True,
    ),
    ("images", cluster_policy({"name": "i", "verifyImages": [{"failureAction": "Audit"}]}), False),
    ("new deny", obj("policies.kyverno.io/v1", "ValidatingPolicy", spec={"validationActions": ["Deny"]}), True),
    ("new audit", obj("policies.kyverno.io/v1", "ValidatingPolicy", spec={"validationActions": ["Audit"]}), False),
    ("new, nothing said", obj("policies.kyverno.io/v1", "ValidatingPolicy", spec={}), None),
    (
        "new, not in admission",
        obj(
            "policies.kyverno.io/v1",
            "ValidatingPolicy",
            spec={"validationActions": ["Deny"], "evaluation": {"admission": {"enabled": False}}},
        ),
        False,
    ),
    ("constraint", obj("constraints.gatekeeper.sh/v1beta1", "K8sX", spec={}), True),
    ("constraint without spec", obj("constraints.gatekeeper.sh/v1beta1", "K8sX"), True),
    ("dryrun", obj("constraints.gatekeeper.sh/v1beta1", "K8sX", spec={"enforcementAction": "dryrun"}), False),
    ("odd action", obj("constraints.gatekeeper.sh/v1beta1", "K8sX", spec={"enforcementAction": "Deny"}), None),
    (
        "scoped to the audit",
        obj(
            "constraints.gatekeeper.sh/v1beta1",
            "K8sX",
            spec={
                "enforcementAction": "scoped",
                "scopedEnforcementActions": [
                    {"action": "deny", "enforcementPoints": [{"name": "audit.gatekeeper.sh"}]},
                    {"action": "warn", "enforcementPoints": [{"name": "*"}]},
                ],
            },
        ),
        False,
    ),
    (
        "scoped to the webhook",
        obj(
            "constraints.gatekeeper.sh/v1beta1",
            "K8sX",
            spec={
                "enforcementAction": "scoped",
                "scopedEnforcementActions": [
                    {"action": "deny", "enforcementPoints": [{"name": "validation.gatekeeper.sh"}]}
                ],
            },
        ),
        True,
    ),
    (
        "scoped to a policy Gatekeeper may not have made",
        obj(
            "constraints.gatekeeper.sh/v1beta1",
            "K8sX",
            spec={
                "enforcementAction": "scoped",
                "scopedEnforcementActions": [{"action": "deny", "enforcementPoints": [{"name": "vap.k8s.io"}]}],
            },
        ),
        None,
    ),
    (
        "armor preset",
        obj("security.kubearmor.com/v1", "KubeArmorPolicy", spec={"presets": [{"action": "Block"}]}),
        True,
    ),
    (
        "nv processes only",
        obj(
            "neuvector.com/v1",
            "NvSecurityRule",
            spec={"target": {"policymode": "Monitor"}, "process_profile": {"mode": "Protect"}},
        ),
        True,
    ),
    (
        "acs fails builds",
        obj("config.stackrox.io/v1alpha1", "SecurityPolicy", spec={"enforcementActions": ["FAIL_BUILD_ENFORCEMENT"]}),
        False,
    ),
    (
        "armor default",
        obj("security.kubearmor.com/v1", "KubeArmorPolicy", spec={"process": {"matchPaths": [{}]}}),
        True,
    ),
    (
        "armor audit",
        obj("security.kubearmor.com/v1", "KubeArmorPolicy", spec={"file": {"matchPaths": [{}]}, "action": "Audit"}),
        False,
    ),
    (
        "armor allow",
        obj("security.kubearmor.com/v1", "KubeArmorPolicy", spec={"file": {"matchPaths": [{}]}, "action": "Allow"}),
        None,
    ),
    (
        "armor system calls",
        obj(
            "security.kubearmor.com/v1",
            "KubeArmorPolicy",
            spec={"syscalls": {"matchSyscalls": [{}]}, "action": "Block"},
        ),
        False,
    ),
    ("nv protect", obj("neuvector.com/v1", "NvSecurityRule", spec={"target": {"policymode": "Protect"}}), True),
    ("nv monitor", obj("neuvector.com/v1", "NvSecurityRule", spec={"target": {"policymode": "Monitor"}}), False),
    ("nv console", obj("neuvector.com/v1", "NvSecurityRule", spec={"target": {"policymode": None}}), None),
    ("acs informs", obj("config.stackrox.io/v1alpha1", "SecurityPolicy", spec={"enforcementActions": []}), False),
    (
        "acs enforces",
        obj("config.stackrox.io/v1alpha1", "SecurityPolicy", spec={"enforcementActions": ["KILL_POD_ENFORCEMENT"]}),
        True,
    ),
    (
        "acs disabled",
        obj(
            "config.stackrox.io/v1alpha1",
            "SecurityPolicy",
            spec={"disabled": True, "enforcementActions": ["KILL_POD_ENFORCEMENT"]},
        ),
        False,
    ),
]


@pytest.mark.parametrize(("held", "want"), [(o, w) for _, o, w in KINDS], ids=[n for n, _, _ in KINDS])
def test_whether_a_policy_blocks(held: dict[str, Any], want: bool | None) -> None:
    found = guards.judge(held)
    assert found is not None and found.blocks is want, found
    r = run(held)
    assert not (r["findings"] and want is not False), r
    if want is False and found.tool != "Red Hat ACS":
        assert guards.exit_code(r) == 1, r
    if want is True and found.tool == "Kyverno":
        assert run(held, KYVERNO)["verdict"] == "ok"
    if want is True and found.tool == "Gatekeeper":
        assert r["verdict"] == "ok"
    if want is None:
        assert guards.exit_code(r) == 5 and found.name in open_(r)


def workload(kind: str, image: str, ns: str = "sec", name: str = "tool", **pod: Any) -> dict[str, Any]:
    template = {"spec": {"containers": [{"name": "c", "image": image}], **pod}}
    return obj("apps/v1", kind, name, ns, spec={"template": template})


KYVERNO = workload("Deployment", "reg.kyverno.io/kyverno/kyverno:v1.19.3")


def tracing(action: str = "Sigkill", *options: Any) -> dict[str, Any]:
    hook = {"call": "x", "selectors": [{"matchActions": [{"action": action}]}]}
    return obj("cilium.io/v1alpha1", "TracingPolicy", spec={"kprobes": [hook], "options": list(options)})


def test_tetragon_policies_that_were_written_to_stop() -> None:
    mode = {"name": "policy-mode", "value": "monitor"}
    assert not run(tracing())["findings"]
    r = run(tracing("Sigkill", mode))
    assert guards.exit_code(r) == 1 and "only watches it" in titles(r)
    assert guards.exit_code(run(tracing("Sigkill", {"name": "policy-mode", "value": "?"}))) == 5
    assert guards.judge(tracing("Post", mode)) is None, "one written to watch does what it was written for"


@pytest.mark.parametrize("bad", [[], "x", 7, {"rules": "x"}, {"rules": [7]}, {"rules": [{"validate": []}]}])
def test_a_policy_that_cannot_be_read_never_counts_as_blocking(bad: Any) -> None:
    held = obj("kyverno.io/v1", "ClusterPolicy", spec=bad)
    r = run(held, cluster_policy(rule(**ENFORCE)))
    assert guards.exit_code(r) == 5, r


@pytest.mark.parametrize("bad", [[], {}, 7, [[]], {"a": []}])
def test_odd_types_do_not_crash(bad: Any) -> None:
    for api, kind in [*guards._KINDS, ("constraints.gatekeeper.sh", "K")]:
        for spec in (
            bad,
            {"action": bad, "process": bad, "file": {"action": bad}},
            {"target": bad, "enforcementActions": bad, "validationActions": bad, "enforcementAction": bad},
            {"enforcementAction": "scoped", "scopedEnforcementActions": [{"enforcementPoints": [{"name": bad}]}]},
            {"kprobes": [{"matchActions": [{"action": bad}]}], "options": [{"name": "policy-mode", "value": bad}]},
            {
                "kprobes": [{"matchActions": [{"action": "Sigkill"}]}],
                "options": [{"name": "policy-mode", "value": bad}],
            },
            {"rules": [{"validate": {"failureAction": bad, "failureActionOverrides": bad}}]},
        ):
            guards.text(run(obj(f"{api}/v1", kind, spec=spec)))


# -- the engine ------------------------------------------------------------------------------------


def test_an_engine_that_only_reports_is_said_and_one_that_blocks_is_not() -> None:
    r = run(cluster_policy(rule()), {**cluster_policy(rule(**AUDIT)), "metadata": {"name": "q"}})
    assert guards.exit_code(r) == 1 and titles(r) == "Kyverno is installed and blocks nothing"
    assert r["findings"][0]["on"] == ["ClusterPolicy p", "ClusterPolicy q"]
    mixed = run(KYVERNO, cluster_policy(rule()), {**cluster_policy(rule(**ENFORCE)), "metadata": {"name": "q"}})
    assert mixed["verdict"] == "ok" and "does not block:\n  - ClusterPolicy p" in guards.text(mixed)
    unsure = run(cluster_policy(rule()), {**cluster_policy(rule(failureAction="?")), "metadata": {"name": "q"}})
    assert guards.exit_code(unsure) == 5, "one that is not known may be the one that blocks"


def test_a_policy_that_changes_objects_is_not_one_that_fails_to_block() -> None:
    mutate = cluster_policy({"name": "m", "mutate": {}})
    assert guards.judge(mutate) is None


def test_kyverno_1_20_no_longer_runs_the_old_kinds() -> None:
    held = cluster_policy(rule(**ENFORCE))
    assert run(held, workload("Deployment", "reg.kyverno.io/kyverno/kyverno:v1.19.3"))["verdict"] == "ok"
    for image in ("ghcr.io/kyverno/kyverno:v1.20.0", "reg.kyverno.io/kyverno/kyverno:v1.21.1@sha256:" + "a" * 64):
        r = run(held, workload("Deployment", image))
        assert guards.exit_code(r) == 1 and "no longer runs this kind" in guards.text(r)
    new = obj("policies.kyverno.io/v1", "ValidatingPolicy", spec={"validationActions": ["Deny"]})
    assert run(new, workload("Deployment", "ghcr.io/kyverno/kyverno:v1.20.0"))["verdict"] == "ok"
    mirror = run(held, workload("Deployment", "registry.corp/mirror/kyverno:v1.20.1"))
    assert guards.exit_code(mirror) == 1, "a mirror keeps the name and not the path"


def test_an_engine_scaled_to_zero_applies_nothing() -> None:
    stopped = {**KYVERNO, "spec": {**KYVERNO["spec"], "replicas": 0}}
    r = run(stopped, cluster_policy(rule(**ENFORCE)))
    assert guards.exit_code(r) == 1 and titles(r) == "Kyverno is scaled to zero"


def test_two_kyvernos_do_not_say_which_runs_the_policies() -> None:
    stray = workload("Deployment", "ghcr.io/kyverno/kyverno:v1.20.0", ns="old")
    r = run(KYVERNO, stray, cluster_policy(rule(**ENFORCE)))
    assert guards.exit_code(r) == 5 and "which Kyverno runs" in open_(r)


@pytest.mark.parametrize("image", ["reg.kyverno.io/kyverno/kyverno@sha256:" + "a" * 64, "x/kyverno:latest", None])
def test_a_kyverno_of_unknown_version_may_no_longer_run_the_old_kinds(image: str | None) -> None:
    held = [cluster_policy(rule(**ENFORCE)), *([workload("Deployment", image)] if image else [])]
    r = run(*held)
    assert guards.exit_code(r) == 5 and "which Kyverno runs is not known" in open_(r)
    assert run(*held, accept=["Kyverno:version"])["verdict"] == "ok"


def test_a_policy_kyverno_says_is_not_ready_does_not_block() -> None:
    status = {"conditions": [{"type": "Ready", "status": "False"}]}
    assert guards.exit_code(run(KYVERNO, {**cluster_policy(rule(**ENFORCE)), "status": status})) == 1
    new = obj("policies.kyverno.io/v1", "ValidatingPolicy", spec={"validationActions": ["Deny"]})
    assert guards.exit_code(run({**new, "status": {"conditionStatus": {"ready": False}}})) == 1
    assert run({**new, "status": {"conditionStatus": {"ready": True}}})["verdict"] == "ok"


@pytest.mark.parametrize(
    ("override", "want"),
    [
        ({"action": "Audit", "namespaces": ["*"]}, None),
        ({"action": "Audit", "namespaces": ["team-*"]}, None),
        ({"action": "Audit"}, None),
        ({"action": "Audit", "namespaces": ["a"], "namespaceSelector": {"matchLabels": {"x": "y"}}}, None),
        ({"action": "Audit", "namespaces": ["a"]}, True),
        ({"action": "Enforce", "namespaces": ["a"]}, True),
        ({"action": "?", "namespaces": ["a"]}, None),
    ],
)
def test_an_override_that_may_audit_everywhere(override: Any, want: bool | None) -> None:
    found = guards.judge(
        cluster_policy(rule(), validationFailureAction="Enforce", validationFailureActionOverrides=[override])
    )
    assert found is not None and found.blocks is want


def test_an_engine_without_a_policy_in_the_files_is_not_fine() -> None:
    for image in ("ghcr.io/kyverno/kyverno:v1.19.0", "openpolicyagent/gatekeeper:v3.20.0"):
        r = run(workload("Deployment", image))
        assert guards.exit_code(r) == 5 and "hold no policy of it" in open_(r)
    r = run(workload("Deployment", "nginx"))
    assert guards.exit_code(r) == 5 and "no security tool" in open_(r)


def binding(*actions: str, policy: str = "p") -> dict[str, Any]:
    spec = {"policyName": policy, "validationActions": list(actions)}
    return obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", "b", spec=spec)


def test_an_admission_policy_does_what_its_binding_says() -> None:
    held = obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", spec={"validations": [{}]})
    empty = obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", spec={"validations": []})
    assert guards.exit_code(run(empty, binding("Deny"))) == 1
    assert run(held, binding("Deny"))["verdict"] == "ok"
    assert guards.exit_code(run(held, binding("Warn", "Audit"))) == 1
    assert guards.exit_code(run(held)) == 5 and "no binding" in open_(run(held))
    assert guards.exit_code(run(held, binding("Deny", policy="another"))) == 5


def test_acs_is_never_judged_by_its_own_objects_alone() -> None:
    r = run(obj("config.stackrox.io/v1alpha1", "SecurityPolicy", spec={"enforcementActions": ["KILL_POD_ENFORCEMENT"]}))
    assert guards.exit_code(r) == 5 and "built-in policies" in open_(r)

    def secured(**control: Any) -> dict[str, Any]:
        return run(obj("platform.stackrox.io/v1alpha1", "SecuredCluster", ns="s", spec={"admissionControl": control}))

    assert "refuses nothing at deploy time" in titles(secured(enforcement="Disabled"))
    assert "does not set" in open_(secured())
    assert "failurePolicy is Ignore" in str(secured(enforcement="Enabled")["notes"])
    assert "failurePolicy" not in str(secured(enforcement="Enabled", failurePolicy="Fail")["notes"])


# -- the sensors -----------------------------------------------------------------------------------

FALCO = "docker.io/falcosecurity/falco:0.44.0"
OUTPUTS = {name: {"enabled": False} for name in guards._FALCO_OUTPUTS}
MUTE: dict[str, Any] = dict(OUTPUTS)
HTTP = {**OUTPUTS, "http_output": {"enabled": True, "url": "http://sidekick:2801"}}


def node(name: str) -> dict[str, Any]:
    return obj("v1", "Node", name)


def pod(on: str, ready: str = "True", owner: str = "falco", **status: Any) -> dict[str, Any]:
    held = obj("v1", "Pod", f"{owner}-{on}", "sec", spec={"nodeName": on})
    held["metadata"]["ownerReferences"] = [{"kind": "DaemonSet", "name": owner}]
    held["status"] = {"phase": "Running", "conditions": [{"type": "Ready", "status": ready}], **status}
    return held


def falco(config: Any = None, image: str = FALCO, **more: Any) -> list[dict[str, Any]]:
    ds = workload("DaemonSet", image, name="falco", volumes=[{"configMap": {"name": "falco"}}])
    ds |= more
    data = {"falco.yaml": config if isinstance(config, str) else json.dumps(HTTP if config is None else config)}
    return [ds, obj("v1", "ConfigMap", "falco", "sec", data=data)]


def test_a_sensor_on_every_node_that_tells_somebody_is_ok_and_not_proof() -> None:
    r = run(*falco(), node("a"), node("b"), pod("a"), pod("b"))
    assert r["verdict"] == "ok" and "not a sensor that sees" in guards.text(r)


@pytest.mark.parametrize(
    "second",
    [
        [],
        [pod("b", "False")],
        [pod("b", phase="Succeeded")],
        [pod("b", owner="another")],
        [{**pod("b"), "status": {}}],
    ],
)
def test_a_node_without_a_working_pod_is_named(second: list[Any]) -> None:
    r = run(*falco(), node("a"), node("b"), pod("a"), *second)
    assert guards.exit_code(r) == 1 and r["findings"][0]["on"] == ["b"]


def test_one_tool_in_two_daemonsets_watches_the_nodes_of_both() -> None:
    first, settings = falco()
    second = {**first, "metadata": {"name": "falco-arm64", "namespace": "sec"}}
    r = run(first, second, settings, node("a"), node("b"), pod("a"), pod("b", owner="falco-arm64"))
    assert r["verdict"] == "ok", r["findings"]
    r = run(first, second, settings, node("a"), node("b"), node("c"), pod("a"), pod("b", owner="falco-arm64"))
    assert r["findings"][0]["on"] == ["c"]


def test_two_installations_on_one_node_are_not_one_on_two() -> None:
    first, settings = falco(status={"numberReady": 1})
    second = {**first, "metadata": {"name": "falco-b", "namespace": "sec"}}
    held = [first, second, settings, node("a"), node("b")]
    assert guards.exit_code(run(*held)) == 5, "two counts do not say they are on two nodes"
    r = run(*held, pod("a"), pod("a", owner="falco-b"))
    assert guards.exit_code(r) == 1 and r["findings"][0]["on"] == ["b"]


def test_nodes_no_sensor_can_watch_are_named_and_not_counted() -> None:
    def labelled(name: str, **labels: str) -> dict[str, Any]:
        held = node(name)
        held["metadata"]["labels"] = {k.replace("__", "/").replace("_", "."): v for k, v in labels.items()}
        return held

    down = {**node("down"), "status": {"conditions": [{"type": "Ready", "status": "False"}]}}
    odd = [
        labelled("win", kubernetes_io__os="windows"),
        {**node("win2"), "status": {"nodeInfo": {"operatingSystem": "windows"}}},
        {**node("far"), "metadata": {"name": "far", "labels": {"eks.amazonaws.com/compute-type": "fargate"}}},
        labelled("virt", type="virtual-kubelet"),
        down,
    ]
    r = run(*falco(), node("a"), pod("a"), *odd)
    assert r["verdict"] == "ok" and all(n in str(r["notes"]) for n in ("win", "win2", "far", "virt", "down"))
    seen = run(*falco(), odd[0], pod("win"))
    assert seen["verdict"] == "ok" and "not counted" not in str(seen["notes"]), "one runs there after all"
    assert guards.exit_code(run(*falco(), down)) == 5, "with every node left out, nothing was judged"


def test_pods_that_were_not_all_exported_are_not_pods_that_are_missing() -> None:
    held = [node("a"), node("b")]
    assert run(*falco(status={"numberReady": 2}), *held, pod("x", owner="other"))["verdict"] == "ok"
    r = run(*falco(status={"numberReady": 2}), *held, pod("a"))
    assert guards.exit_code(r) == 5 and "all of its Pods" in open_(r)


def test_a_sensor_that_should_block_needs_its_policies_and_the_other_way_round() -> None:
    for tool, image in (
        ("KubeArmor", "kubearmor/kubearmor:v1"),
        ("NeuVector", "rancher/mirrored-neuvector-enforcer:5"),
    ):
        r = run(workload("DaemonSet", image), node("a"), pod("a", owner="tool"))
        assert guards.exit_code(r) == 5 and f"{tool} is installed and the files hold no policy" in open_(r)
    r = run(workload("DaemonSet", "quay.io/stackrox-io/collector:4"), node("a"), pod("a", owner="tool"))
    assert guards.exit_code(r) == 5 and "built-in policies" in open_(r)
    for held in (tracing(), obj("security.kubearmor.com/v1", "KubeArmorPolicy", spec={"file": {"a": 1}})):
        assert guards.exit_code(run(held)) == 5 and "no DaemonSet of it" in open_(run(held))


def test_accepting_one_thing_about_falco_accepts_no_other() -> None:
    unclear = on_one({"http_output": {"enabled": False}})
    keys = [x["acceptAs"] for x in unclear["notDetermined"]]
    mute = [*falco(MUTE), node("a"), pod("a")]
    assert guards.exit_code(run(*mute, accept=keys)) == 1
    first, second = falco(), [{**o, "metadata": {**o["metadata"], "namespace": "sec2"}} for o in falco("a: [")]
    r = run(first[0], *second, node("a"), pod("a"), accept=["Falco:sec/falco:settings-not-found"])
    assert guards.exit_code(r) == 5 and "sec2/falco" in open_(r)


def test_accepting_one_node_does_not_accept_the_next() -> None:
    held = [*falco(), node("a"), node("b"), pod("a")]
    assert run(*held, accept=["Falco:no-sensor@b"])["verdict"] == "ok"
    r = run(*held, node("c"), accept=["Falco:no-sensor@b"])
    assert guards.exit_code(r) == 1 and r["findings"][0]["acceptAs"] == ["Falco:no-sensor@c"]
    assert "accepted as Falco:no-sensor" in open_(run(*held, accept=["Falco:no-sensor"]))


def test_coverage_is_not_guessed() -> None:
    assert "not known" in open_(run(*falco(), node("a")))
    assert "not known" in open_(run(*falco(), pod("a")))
    r = run(*falco(status={"numberReady": 1}), node("a"), node("b"))
    assert guards.exit_code(r) == 1 and "runs on 1 of 2 nodes" in titles(r)
    assert guards.exit_code(run(*falco(status={"numberReady": 2}), node("a"), node("b"))) in (0, 5)


def test_a_sensor_that_ran_out_of_memory() -> None:
    killed = {"name": "c", "restartCount": 3, "lastState": {"terminated": {"reason": "OOMKilled"}}}
    r = run(*falco(), node("a"), pod("a", containerStatuses=[killed]))
    assert guards.exit_code(r) == 1 and "more memory" in titles(r)
    r = run(*falco(), node("a"), pod("a", containerStatuses=[{"name": "c", "restartCount": 3}]))
    assert r["verdict"] == "ok" and "restarted 3 time(s)" in str(r["notes"])


def on_one(config: Any, **more: Any) -> dict[str, Any]:
    return run(*falco(config, **more), node("a"), pod("a"))


def test_alerts_that_go_nowhere() -> None:
    assert "alerts nowhere" in titles(on_one(MUTE))
    assert "alerts nowhere" in titles(on_one({**MUTE, "http_output": {"enabled": True, "url": ""}}))
    assert guards.exit_code(on_one({"http_output": {"enabled": False}})) == 5, "the other outputs are not named"
    r = on_one({**MUTE, "stdout_output": {"enabled": True}})
    assert r["verdict"] == "ok" and "own pod's log only" in str(r["notes"])
    assert on_one({**MUTE, "grpc_output": {"enabled": True}})["verdict"] == "ok"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "a: [",
        "- x",
        {**HTTP, "http_output": {}},
        {**HTTP, "http_output": {"enabled": "yes"}},
        {**HTTP, "file_output": []},
        "http_output: {enabled: true, url: x}\nhttp_output: {enabled: false}",
    ],
)
def test_a_falco_yaml_that_does_not_say_is_not_fine(bad: Any) -> None:
    assert guards.exit_code(on_one(bad)) == 5


def test_a_falco_without_its_settings_or_with_others_on_the_command_line() -> None:
    ds, _ = falco()
    assert "falco.yaml was not found" in open_(run(ds, node("a"), pod("a")))
    ds["spec"]["template"]["spec"]["containers"][0]["args"] = ["-o", "http_output.enabled=false"]
    assert "command line" in open_(run(ds, falco()[1], node("a"), pod("a")))


def test_falco_rules_that_are_off() -> None:
    off, back = {"disable": {"rule": "*"}}, {"enable": {"rule": "Terminal shell in container"}}
    assert "every Falco rule" in titles(on_one({**HTTP, "rules": [off]}))
    assert "every Falco rule" in titles(on_one({**HTTP, "rules": [back, off]})), "the order counts"
    r = on_one({**HTTP, "rules": [off, {"enable": {"tag": "*"}}]})
    assert r["verdict"] == "ok" and "runs only" not in str(r["notes"])
    r = on_one({**HTTP, "rules": [off, back]})
    assert r["verdict"] == "ok" and "runs only these rules: Terminal shell" in str(r["notes"])
    assert "is switched off" in str(on_one({**HTTP, "rules": [{"disable": {"tag": "network"}}]})["notes"])
    assert "or more severe" in str(on_one({**HTTP, "priority": "Critical"})["notes"])


def test_a_falco_that_loads_nothing_or_reads_more_settings() -> None:
    assert "loads no rules" in titles(on_one({**HTTP, "rules_files": []}))
    assert on_one({**HTTP, "rules_files": ["/etc/falco/falco_rules.yaml"]})["verdict"] == "ok"
    assert "whether you have any" in open_(on_one({**HTTP, "priority": "emergency"}))

    def options(*args: str) -> dict[str, Any]:
        ds, settings = falco()
        ds["spec"]["template"]["spec"]["containers"][0]["args"] = list(args)
        return run(ds, settings, node("a"), pod("a"))

    assert guards.exit_code(options("-o", 'rules[]={"disable":{"rule":"*"}}')) == 5
    assert guards.exit_code(options("-c", "/other/falco.yaml")) == 5
    assert options("/usr/bin/falco", "-pk", "-o", "json_output=true")["verdict"] == "ok"
    more = {**HTTP, "config_files": ["/etc/falco/config.d"]}
    ds, settings = falco(more)
    assert run(ds, settings, node("a"), pod("a"))["verdict"] == "ok"
    inside = ds["spec"]["template"]["spec"]
    inside["volumes"].append({"name": "more", "configMap": {"name": "more"}})
    inside["containers"][0]["volumeMounts"] = [{"name": "more", "mountPath": "/etc/falco/config.d/"}]
    assert "also reads settings from config_files" in open_(run(ds, settings, node("a"), pod("a")))
    for entry, at in (({"path": "/etc/falco/d", "strategy": "override"}, "/etc/falco/d"), ("/x/99.yaml", "/x")):
        inside["containers"][0]["volumeMounts"][0]["mountPath"] = at
        _, settings = falco({**HTTP, "config_files": [entry]})
        assert "also reads settings" in open_(run(ds, settings, node("a"), pod("a"))), entry


def test_a_word_anybody_may_use_is_not_a_sensor() -> None:
    assert guards._sensor(workload("DaemonSet", "example.com/billing/enforcer:1")) is None
    assert guards._sensor(workload("DaemonSet", "docker.io/otel/collector:1")) is None
    assert guards._sensor(workload("DaemonSet", "docker.io/neuvector/enforcer:5")) == "NeuVector"
    red_hat = "registry.redhat.io/advanced-cluster-security/rhacs-collector-rhel8@sha256:" + "0" * 64
    assert guards._sensor(workload("DaemonSet", red_hat)) == "Red Hat ACS"


# -- the command -----------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: Any) -> None:
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [cluster_policy(rule())]}))
    assert main(["posture", "guards", "-f", str(p)]) == 1
    said = capsys.readouterr().out
    assert "HIGH Kyverno is installed and blocks nothing" in said and "--accept 'Kyverno:only-reports'" in said
    assert main(["posture", "guards", "-f", str(p), "--accept", "Kyverno:only-reports"]) == 0
    capsys.readouterr()
    assert main(["--format", "json", "posture", "guards", "-f", str(p), "--accept", "nothing"]) == 1
    assert "accepted as nothing" in json.loads(capsys.readouterr().out)["notDetermined"][0]["what"]


def test_a_key_written_twice_is_not_read(tmp_path: Path) -> None:
    text = json.dumps(cluster_policy(rule(**ENFORCE))).replace('"Enforce"', '"Enforce", "failureAction": "Audit"')
    r = guards.report([("x", load_documents(text))])
    assert guards.exit_code(r) == 5 and "written twice" in open_(r)
