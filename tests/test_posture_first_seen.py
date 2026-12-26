"""`posture first-seen` (G680): what an account did that it never did before, held to the recorded attacks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, detections, firstseen
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
CI = "system:serviceaccount:build:ci"


def ev(verb: str, kind: str = "", ns: str = "", name: str = "", who: str = CI, day: int = 1, code: int = 200,
       **more: Any) -> Obj:  # fmt: skip
    kind, _, sub = kind.partition("/")
    resource, _, group = kind.partition(".")
    ref = {"resource": resource, "apiGroup": group, "subresource": sub, "namespace": ns, "name": name}
    ev.n = n = getattr(ev, "n", 0) + 1  # type: ignore[attr-defined]
    at = f"2026-12-{day:02}T10:00:00.{n % 1000000:06}Z"
    out: Obj = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": f"id-{n}",
        "stage": "ResponseComplete", "requestURI": "/api", "verb": verb, "user": {"username": who},
        "sourceIPs": ["10.0.0.1"], "userAgent": "app/1", "responseStatus": {"code": code},
        "requestReceivedTimestamp": at, "stageTimestamp": at}  # fmt: skip
    if resource:
        out["objectRef"] = {k: v for k, v in ref.items() if v}
    return {**out, **more}


def said(past: list[Obj], log: list[Obj], accepted: tuple[str, ...] = ()) -> Obj:
    r, _ = firstseen.report(firstseen.learn(map(json.dumps, past)), map(json.dumps, log), accepted)
    return r


def news(past: list[Obj], log: list[Obj]) -> list[tuple[str, str]]:
    """What is new, with what is only close to it as "near"."""
    r = said(past, log)
    return [(n["severity"], n["what"]) for f in r["findings"] for n in f["new"]] + [
        ("near", n["what"]) for n in r["near"]
    ]


#: Something that everybody does, so that the past holds a read
USUAL = [ev("list", "pods", "build"), ev("get", "configmaps", "build", "settings")]
RBAC, CSR = "rbac.authorization.k8s.io", "certificatesigningrequests.certificates.k8s.io"


# ------------------------------------------------------------------------------------------------- real attacks


def test_it_finds_the_attacker_in_every_recorded_attack() -> None:
    _, tapes = detections.recordings()
    (ordinary,) = [t for t in tapes if not t.attack]
    found = 0
    for t in tapes:
        if not t.attack:
            continue
        r = said(ordinary.lines, t.lines)
        assert t.attack & {x for f in r["findings"] for n in f["new"] for x in n["auditIDs"]}, t.id
        # Nobody else has a finding: not the controllers that did what the attack gave them to do either.
        assert all(t.attack & {x for n in f["new"] for x in n["auditIDs"]} for f in r["findings"]), t.id
        found += 1
    assert found == 21


def test_the_same_work_again_is_nothing_new() -> None:
    _, tapes = detections.recordings()
    (ordinary,) = [t for t in tapes if not t.attack]
    again = json.loads(json.dumps(ordinary.lines).replace("2026-12-26T", "2026-12-28T"))
    r = said(ordinary.lines, again)
    assert r["verdict"] == "ok" and r["otherNew"] == {} and r["findings"] == r["near"] == []


# ------------------------------------------------------------------------------------------------- what is new


@pytest.mark.parametrize(("event", "level", "what"), [
    (("list", "secrets"), "high", "reads all secrets of every namespace"),
    (("list", "secrets", "", "adm"), "high", "reads all secrets of every namespace"),
    (("list", "secrets", "build"), "high", "reads all secrets in build"),
    (("get", "secrets", "build", "db"), "medium", "reads secrets in build"),
    (("create", "secrets", "build", "db"), "medium", "create secrets in build"),
    (("get", "pods/exec", "shop", "web"), "high", "opens pods/exec in shop"),
    (("create", "pods/attach", "shop", "web"), "high", "opens pods/attach in shop"),
    (("create", "pods/portforward", "shop", "web"), "medium", "opens pods/portforward in shop"),
    (("get", "pods/proxy", "shop", "web"), "medium", "opens pods/proxy in shop"),
    (("get", "services/proxy", "shop", "web"), "medium", "opens services/proxy in shop"),
    (("get", "nodes/proxy", "", "n1"), "high", "opens nodes/proxy"),
    (("get", "virtualmachineinstances.subresources.kubevirt.io/console", "shop", "a"), "high",
     "opens virtualmachineinstances.subresources.kubevirt.io/console in shop"),
    (("patch", "pods/ephemeralcontainers", "shop", "web"), "high", "patch pods/ephemeralcontainers in shop"),
    (("create", "serviceaccounts/token", "shop", "web"), "high", "create serviceaccounts/token in shop"),
    (("create", "pods", "shop"), "medium", "create pods in shop"),
    (("create", "pods/binding", "shop", "web"), "medium", "create pods/binding in shop"),
    (("create", "bindings", "shop", "web"), "medium", "create bindings in shop"),
    (("create", "daemonsets.apps", "shop", "a"), "high", "create daemonsets.apps in shop"),
    *((("patch", k, "shop", "a"), "medium", f"patch {k} in shop") for k in (
        "deployments.apps", "statefulsets.apps", "replicasets.apps", "jobs.batch", "cronjobs.batch",
        "replicationcontrollers", "serviceaccounts", "endpoints", "endpointslices.discovery.k8s.io",
        "ingresses.networking.k8s.io", "routes.route.openshift.io", "applications.argoproj.io",
        "subscriptions.operators.coreos.com", "kustomizations.kustomize.toolkit.fluxcd.io", "taskruns.tekton.dev",
        "helmcharts.helm.cattle.io", "externalsecrets.external-secrets.io", "deploymentconfigs.apps.openshift.io",
        "networkpolicies.networking.k8s.io", "networkpolicies.crd.projectcalico.org",
        "ciliumnetworkpolicies.cilium.io", "authorizationpolicies.security.istio.io",
        "egressfirewalls.k8s.ovn.org")),
    *((("update", k, "", "a"), "high", f"update {k}") for k in (
        f"clusterroles.{RBAC}", f"clusterrolebindings.{RBAC}", "clusterrolebindings.authorization.openshift.io",
        "securitycontextconstraints.security.openshift.io", "groups.user.openshift.io",
        "oauthclients.oauth.openshift.io",
        "oauths.config.openshift.io", "machineconfigs.machineconfiguration.openshift.io",
        "validatingwebhookconfigurations.admissionregistration.k8s.io", "apiservices.apiregistration.k8s.io",
        "customresourcedefinitions.apiextensions.k8s.io", "clusterpolicies.kyverno.io",
        "k8srequiredlabels.constraints.gatekeeper.sh", "clusteradmissionpolicies.policies.kubewarden.io",
        "securitypolicies.config.stackrox.io", "falcos.instance.falco.org", "tracingpolicies.cilium.io",
        "clusterlogforwarders.observability.openshift.io")),
    *((("update", k, "shop", "a"), "high", f"update {k} in shop") for k in (f"roles.{RBAC}", f"rolebindings.{RBAC}")),
    *((("patch", k, "", "a"), "medium", f"patch {k}") for k in (
        "nodes", "persistentvolumes", "runtimeclasses.node.k8s.io", "storageclasses.storage.k8s.io",
        "csidrivers.storage.k8s.io", "ciliumclusterwidenetworkpolicies.cilium.io",
        "globalnetworkpolicies.crd.projectcalico.org", "clusternetworkpolicies.policy.networking.k8s.io")),
    (("delete", "deployments.apps", "shop", "a"), "medium", "delete deployments.apps in shop"),
    (("delete", "daemonsets.apps", "falco", "a"), "high", "delete daemonsets.apps in falco"),
    (("delete", "daemonsets.apps", "monitoring", "falco"), "high", "delete daemonsets.apps in monitoring/falco"),
    (("patch", "configmaps", "monitoring", "falco-rules"), "high", "patch configmaps in monitoring/falco-rules"),
    (("delete", "services", "tools", "kyverno-svc"), "medium", "delete services in tools/kyverno-svc"),
    (("patch", "deployments.apps/scale", "tools", "kyverno-admission-controller"), "high",
     "patch deployments.apps/scale in tools/kyverno-admission-controller"),
    (("patch", "deployments.apps/scale", "kyverno", "a"), "high", "patch deployments.apps/scale in kyverno"),
    (("patch", "deployments.apps/scale", "kube-system", "a"), "high", "patch deployments.apps/scale in kube-system"),
    (("update", f"{CSR}/approval", "", "a"), "high", f"update {CSR}/approval"),
    (("create", CSR, "", "a"), "medium", f"create {CSR}"),
    (("delete", "events", "shop", "a"), "high", "delete events in shop"),
    (("deletecollection", "events.events.k8s.io", "shop"), "high", "deletecollection events.events.k8s.io in shop"),
    (("deletecollection", "events"), "high", "deletecollection events of every namespace"),
    (("delete", "persistentvolumeclaims", "shop", "a"), "medium", "delete persistentvolumeclaims in shop"),
    (("delete", "backups.velero.io", "velero", "a"), "medium", "delete backups.velero.io in velero"),
    (("delete", "namespaces", "shop", "shop"), "medium", "delete namespaces in shop"),
    (("deletecollection", "configmaps", "shop"), "medium", "deletecollection configmaps in shop"),
    (("patch", "namespaces", "shop", "shop"), "medium", "patch namespaces in shop"),
    (("patch", "configmaps", "kube-system", "coredns"), "high", "patch configmaps in kube-system"),
    (("patch", "services", "kube-system", "kube-dns"), "medium", "patch services in kube-system"),
    (("create", "selfsubjectrulesreviews.authorization.k8s.io"), "medium",
     "create selfsubjectrulesreviews.authorization.k8s.io"),
    (("create", "selfsubjectrulesreviews.authorization.openshift.io"), "medium",
     "create selfsubjectrulesreviews.authorization.openshift.io"),
])  # fmt: skip
def test_what_an_attacker_has_a_use_for(event: tuple[str, ...], level: str, what: str) -> None:
    alice = {"user": {"username": "alice"}}
    assert news(USUAL, [ev(*event, day=20, **alice)]) == [(level, what)]
    # Not when it did so before, and a step lower when it did not succeed.
    assert news([*USUAL, ev(*event, **alice)], [ev(*event, day=20, **alice)]) == []
    for code in (400, 401, 403, 404, 422, 500, 504):
        r = said(USUAL, [ev(*event, day=20, code=code, **alice)])
        (new,) = [*(n for f in r["findings"] for n in f["new"]), *r["near"]]
        if event[1].endswith("/proxy") and code not in (401, 403):  # what is behind it answered
            assert new["severity"] == level and "succeed" not in new["why"]
        elif code >= 500 and not what.startswith("reads"):
            assert new["severity"] == level and "may be done all the same" in new["why"]
        else:
            assert new["why"].endswith(": did not succeed") and bool(r["findings"]) is (level == "high")


@pytest.mark.parametrize(("level", "kinds"), [
    ("high", ["kubeapiservers.operator.openshift.io", "clusterlogforwarders.logging.openshift.io",
              "nvsecurityrules.neuvector.com", "vulnerabilityreports.aquasecurity.github.io",
              "tracingpoliciesnamespaced.cilium.io", "globalrolebindings.management.cattle.io",
              "iampolicymembers.iam.cnrm.cloud.google.com", "roles.iam.services.k8s.aws"]),
    ("medium", ["certificates.cert-manager.io", "compositions.apiextensions.crossplane.io", "machines.cluster.x-k8s.io",
                "builds.build.openshift.io", "virtualmachines.kubevirt.io", "nodepools.karpenter.sh",
                "services.serving.knative.dev", "notebooks.kubeflow.org", "rayclusters.ray.io",
                "secretproviderclasses.secrets-store.csi.x-k8s.io", "sealedsecrets.bitnami.com",
                "httproutes.gateway.networking.k8s.io", "gateways.gateway.networking.k8s.io",
                "tcproutes.gateway.networking.k8s.io", "tlsroutes.gateway.networking.k8s.io",
                "grpcroutes.gateway.networking.k8s.io", "virtualservices.networking.istio.io",
                "gateways.networking.istio.io", "services", "ingressroutes.traefik.io",
                "ingressroutes.traefik.containo.us", "ingressroutetcps.traefik.io", "httpproxies.projectcontour.io",
                "ciliumlocalredirectpolicies.cilium.io", "daemonsets.apps.kruise.io", "scaledjobs.keda.sh",
                "machinesets.machine.openshift.io", "sparkapplications.sparkoperator.k8s.io",
                "clusterextensions.olm.operatorframework.io", "controllerrevisions.apps", "restores.velero.io",
                "volumesnapshots.snapshot.storage.k8s.io", "kafkaconnects.kafka.strimzi.io",
                "network-attachment-definitions.k8s.cni.cncf.io"]),
])  # fmt: skip
def test_more_kinds_that_do_something_for_an_attacker(level: str, kinds: list[str]) -> None:
    for kind in kinds:
        assert news(USUAL, [ev("create", kind, "shop", "a", day=20, who="eve")]) == [(level, f"create {kind} in shop")]


def test_where_guards_run() -> None:
    for ns in ("falco", "kyverno", "gatekeeper-system", "stackrox", "rhacs-operator", "kubewarden", "neuvector",
               "tetragon", "trivy-system", "calico-system", "calico-apiserver", "tigera-operator", "cosign-system",
               "sysdig-agent", "twistlock", "aqua", "wiz", "qualys", "istio-system", "cert-manager",
               "argocd", "flux-system"):  # fmt: skip
        assert news(USUAL, [ev("patch", "configmaps", ns, "a", day=20)])[0][0] == "high", ns
        assert news(USUAL, [ev("delete", "services", ns, "a", day=20)])[0][0] == "medium", ns
        assert news(USUAL, [ev("delete", "deployments.apps", ns, "a", day=20)])[0][0] == "high", ns


@pytest.mark.parametrize("event", [
    ("list", "nodes"), ("get", "pods", "shop", "a"), ("patch", "configmaps", "shop", "a"),
    ("delete", "pods", "shop", "a"), ("patch", "deployments.apps/scale", "shop", "a"),
    ("patch", "pods/status", "shop", "a"), ("update", f"{CSR}/status", "", "a"), ("get", ""),
    ("create", "subjectaccessreviews.authorization.k8s.io"), ("list", f"clusterrolebindings.{RBAC}"),
    ("create", "selfsubjectaccessreviews.authorization.openshift.io"),
    ("create", "pods/eviction", "shop", "a"), ("create", "widgets.example.com", "shop", "a"),
])  # fmt: skip
def test_what_the_table_does_not_judge_is_named(event: tuple[str, ...]) -> None:
    r = said(USUAL, [ev(*event, day=20), ev(*event, day=20)])
    (what,) = r["otherNew"][CI]
    assert r["verdict"] == "ok" and r["near"] == []
    told = firstseen.text(r)
    assert f"new as well, and not in the table of what is judged here: {what}\n" in told
    assert "It judges what is in its own table" in told
    assert said([*USUAL, ev(*event)], [ev(*event, day=20)])["otherNew"] == {}
    more = said(USUAL, [ev(*event, day=20), ev(*event, day=20, who="eve")])
    assert f"{what} (2 accounts)" in firstseen.text(more)


def test_a_group_that_only_ends_like_another_is_not_of_it() -> None:
    for kind in ("things.mykyverno.io", "things.notargoproj.io", "things.myvelero.io"):
        assert said(USUAL, [ev("create", kind, "shop", "a", day=20)])["otherNew"] == {CI: [f"create {kind} in shop"]}


def test_a_dry_run_changes_nothing() -> None:
    uri = {"requestURI": "/api/v1/namespaces/shop/pods?dryRun=All"}
    assert news(USUAL, [ev("create", "pods", "shop", day=20, **uri)]) == []
    # And one of the past is no reason to take the real thing for usual.
    assert news([*USUAL, ev("create", "pods", "shop", **uri)], [ev("create", "pods", "shop", day=20)])
    # A token is made all the same, a deletion can ask its body instead, and a command knows no trial.
    for real in (("create", "serviceaccounts/token", "shop", "a"), ("delete", "clusterpolicies.kyverno.io", "", "a"),
                 ("deletecollection", "events", "shop"), ("create", "pods/exec", "shop", "a")):  # fmt: skip
        assert news(USUAL, [ev(*real, day=20, **uri)])[0][0] == "high", real


def test_where_it_is_done_counts() -> None:
    own = [*USUAL, ev("list", "secrets", "build")]
    assert news(own, [ev("list", "secrets", day=20)]) == [("high", "reads all secrets of every namespace")]
    # In one more namespace it is a step lower, but for a part of the cluster.
    assert news(own, [ev("list", "secrets", "shop", day=20)]) == [("medium", "reads all secrets in shop")]
    for part in ("kube-system", "openshift-monitoring"):
        assert news(own, [ev("list", "secrets", part, day=20)]) == [("high", f"reads all secrets in {part}")]
    # Who read them all has read each.
    assert news(own, [ev("get", "secrets", "build", "db", day=20)]) == []
    assert news(own, [ev("get", "secrets", "shop", "db", day=20)]) == [("medium", "reads secrets in shop")]
    for less in (("get", "secrets", "shop", "db"), ("watch", "secrets", "shop")):
        assert news([ev("list", "secrets")], [ev(*less, day=20)]) == []
    one = [*USUAL, ev("get", "secrets", "build", "db")]
    assert news(one, [ev("get", "secrets", "build", "db", day=20)]) == []
    assert news(one, [ev("get", "secrets", "build", "other", day=20)]) == [("near", "reads secrets in build")]
    system = [*USUAL, ev("get", "secrets", "kube-system", "db")]
    assert news(system, [ev("get", "secrets", "kube-system", "other", day=20)]) == [
        ("medium", "reads secrets in kube-system")]  # fmt: skip
    # An object that is in no namespace is told by its name.
    bound = [*USUAL, ev("create", f"clusterrolebindings.{RBAC}", "", "view")]
    assert news(bound, [ev("create", f"clusterrolebindings.{RBAC}", "", "view", day=20)]) == []
    assert news(bound, [ev("create", f"clusterrolebindings.{RBAC}", "", "evil", day=20)]) == [
        ("medium", f"create clusterrolebindings.{RBAC}")]  # fmt: skip


def test_who_does_it_in_many_places_does_it_anywhere() -> None:
    wide = [*USUAL, *(ev("create", "pods", f"team-{c}") for c in "abcde")]
    assert news(wide, [ev("create", "pods", "team-f", day=20)]) == [("near", "create pods in team-f")]
    assert news(wide[:-1], [ev("create", "pods", "team-f", day=20)]) == [("medium", "create pods in team-f")]
    assert news(wide, [ev("create", "pods", "kube-system", day=20)]) == [("medium", "create pods in kube-system")]
    # Namespaces of the cluster itself do not make somebody known everywhere.
    parts = [*USUAL, *(ev("create", "daemonsets.apps", f"openshift-{c}", "a") for c in "abcde")]
    assert news(parts, [ev("create", "daemonsets.apps", "shop", "a", day=20)])[0][0] == "medium"
    # A grant or a guard in no namespace is a finding however many there were.
    for kind in (f"clusterrolebindings.{RBAC}", "validatingwebhookconfigurations.admissionregistration.k8s.io"):
        wide = [*USUAL, *(ev("create", kind, "", f"b-{c}") for c in "abcde")]
        assert news(wide, [ev("create", kind, "", "evil", day=20)]) == [("medium", f"create {kind}")]
    disks = [*USUAL, *(ev("create", "persistentvolumes", "", f"b-{c}") for c in "abcde")]
    assert news(disks, [ev("create", "persistentvolumes", "", "f", day=20)]) == [("near", "create persistentvolumes")]
    assert news(disks[:-1], [ev("create", "persistentvolumes", "", "f", day=20)])[0][0] == "medium"
    wide = [*USUAL, *(ev("get", "pods/exec", f"n-{c}", "a") for c in "abcde")]
    assert news(wide, [ev("get", "pods/exec", "n-x", "a", day=20)]) == [("near", "opens pods/exec in n-x")]
    wide = [*USUAL, *(ev("create", f"clusterrolebindings.{RBAC}", "", f"b-{c}") for c in "abcde")]
    evil = ev("create", f"clusterrolebindings.{RBAC}", "", "evil", day=20)
    assert "(evil)" in firstseen.text(said(wide, [evil]))
    wide += [
        ev("create", f"clusterrolebindings.{RBAC}", "", f"b-{chr(97 + i // 26)}{chr(97 + i % 26)}") for i in range(60)
    ]
    assert news(wide, [evil]) == [("medium", f"create clusterrolebindings.{RBAC}")]
    # Many Secrets of one namespace are one place.
    many = [*USUAL, *(ev("get", "secrets", "build", f"s-{c}") for c in "abcdefgh")]
    assert news(many, [ev("get", "secrets", "shop", "x", day=20)]) == [("medium", "reads secrets in shop")]
    assert news(many, [ev("get", "secrets", "build", "x", day=20)]) == [("near", "reads secrets in build")]
    more = [*USUAL, *(ev("get", "secrets", "build", f"s{chr(97 + i // 26)}{chr(97 + i % 26)}") for i in range(60))]
    assert news(more, [ev("get", "secrets", "build", "x", day=20)]) == []
    assert news(more, [ev("get", "secrets", "shop", "x", day=20)]) == [("medium", "reads secrets in shop")]
    # One Secret in each of many namespaces says nothing about another one of kube-system.
    spread = [*USUAL, *(ev("get", "secrets", f"n{chr(97 + i // 26)}{chr(97 + i % 26)}", "a") for i in range(60)),
              ev("get", "secrets", "kube-system", "a")]  # fmt: skip
    assert news(spread, [ev("get", "secrets", "kube-system", "b", day=20)])[0][0] == "medium"


def test_a_part_of_the_cluster_does_its_things_wherever_there_is_work() -> None:
    for who in ("system:serviceaccount:kube-system:job-controller", "system:kube-scheduler", "system:node:n1"):
        past = [*USUAL, ev("create", "pods", "shop", who=who)]
        assert news(past, [ev("create", "pods", "kube-system", who=who, day=20)]) == []
        assert news(past, [ev("create", "daemonsets.apps", "shop", who=who, day=20)])[0][0] == "high"
    # An add-on in kube-system is no part of it, and somebody who only has the name of a part is not that one.
    addon = "system:serviceaccount:kube-system:tiller"
    past = [*USUAL, ev("create", f"clusterrolebindings.{RBAC}", "", "a", who=addon),
            ev("get", "pods/exec", "shop", "a", who=addon)]  # fmt: skip
    for one in (("create", f"clusterrolebindings.{RBAC}", "", "evil"), ("get", "pods/exec", "openshift-etcd", "a")):
        assert news(past, [ev(*one, who=addon, day=20)])[0][0] == "medium"
    for name in ("namespace-controller", "system:serviceaccount:shop:namespace-controller"):
        gone = ev("delete", "validatingwebhookconfigurations.admissionregistration.k8s.io", "", "a", who=name, day=20)
        assert news(USUAL, [gone])[0][0] == "high"
    # An operator of OpenShift, in another namespace of the platform
    who = "system:serviceaccount:openshift-ingress-operator:ingress-operator"
    past = [*USUAL, ev("update", "configmaps", "openshift-ingress", "a", who=who),
            ev("update", "configmaps", "openshift-config-managed", "a", who=who)]  # fmt: skip
    assert news(past, [ev("update", "configmaps", "openshift-dns", "a", who=who, day=20)])[0][0] == "medium"


@pytest.mark.parametrize(("who", "event"), [
    ("system:serviceaccount:kube-system:namespace-controller", ("deletecollection", "events", "shop")),
    ("system:serviceaccount:kube-system:namespace-controller", ("deletecollection", f"rolebindings.{RBAC}", "shop")),
    ("system:serviceaccount:kube-system:daemon-set-controller", ("create", "pods", "shop")),
    ("system:serviceaccount:kube-system:generic-garbage-collector", ("delete", "daemonsets.apps", "shop", "a")),
    ("system:serviceaccount:kube-system:clusterrole-aggregation-controller",
     ("patch", f"clusterroles.{RBAC}", "", "a")),
    ("system:apiserver", ("update", f"clusterroles.{RBAC}", "", "a")),
    ("system:kube-controller-manager", ("update", "secrets", "shop", "a")),
    ("system:node:n1", ("create", "serviceaccounts/token", "shop", "a")),
])  # fmt: skip
def test_what_a_part_of_kubernetes_is_there_for_is_no_finding(who: str, event: tuple[str, ...]) -> None:
    assert said(USUAL, [ev(*event, who=who, day=20)])["verdict"] == "ok"
    near = said(USUAL, [ev(*event, who=who, day=20)])["near"]
    assert bool(near) is (firstseen._weigh(*_weighed(event))[0] == "high")  # type: ignore[index]
    # Another account of the same name, and another deed, are nothing of the kind.
    assert said(USUAL, [ev(*event, who=who.replace("kube-system", "other").replace("system:apis", "apis").replace(
        "system:kube-c", "kube-c").replace("system:node", "node"), day=20)])["near"] == []  # fmt: skip
    for never in (("get", "pods/exec", "shop", "a"), ("patch", "pods/ephemeralcontainers", "shop", "a")):
        assert news(USUAL, [ev(*never, who=who, day=20)])[0][0] == "high"


def _weighed(event: tuple[str, ...]) -> tuple[firstseen.Deed, str]:
    from kube_noob.containment import runtime

    deed, place = firstseen._deed(runtime._event(ev(*event)))
    return deed, place[0]


def test_a_duty_has_its_verbs() -> None:
    node = "system:node:n1"
    assert news(USUAL, [ev("get", "secrets", "shop", "a", who=node, day=20)]) == []
    assert news(USUAL, [ev("list", "secrets", who=node, day=20)])[0][0] == "high"
    part = "system:serviceaccount:kube-system:{}"
    for name, one in (("horizontal-pod-autoscaler", ("update", "deployments.apps/scale", "istio-system", "istiod")),
                      ("ttl-controller", ("patch", "nodes", "", "n1")),
                      ("root-ca-cert-publisher", ("create", "configmaps", "openshift-new", "kube-root-ca.crt")),
                      ("pv-protection-controller", ("update", "persistentvolumes", "", "a")),
                      ("legacy-service-account-token-cleaner", ("delete", "secrets", "shop", "a")),
                      ("namespace-controller", ("update", "namespaces/finalize", "shop", "shop"))):  # fmt: skip
        assert said(USUAL, [ev(*one, who=part.format(name), day=20)])["verdict"] == "ok", name
    group = {"user": {"username": node, "groups": ["system:nodes", "system:masters"]}}
    assert news(USUAL, [ev("get", "nodes", "", "n1", day=20, **group)])[0][0] == "high"
    for name, one in (("namespace-controller", ("delete", "clusterpolicies.kyverno.io", "", "a")),
                      ("horizontal-pod-autoscaler", ("delete", "deployments.apps", "istio-system", "istiod")),
                      ("ttl-controller", ("create", "nodes", "", "n1")),
                      ("daemon-set-controller", ("create", "daemonsets.apps", "shop", "a"))):  # fmt: skip
        assert said(USUAL, [ev(*one, who=part.format(name), day=20)])["verdict"] == "at-risk", name


def test_one_name_for_what_is_made_anew_each_time() -> None:
    for who, other in (("system:node:n1", "system:node:n2"), ("system:bootstrap:abcdef", "system:bootstrap:ghijkl")):
        past = [*USUAL, ev("create", CSR, "", "a", who=who)]
        assert news(past, [ev("create", CSR, "", "a", who=other, day=20)]) == []
    who = "system:serviceaccount:pr-{}:test"
    past = [*USUAL, ev("get", "secrets", "pr-1001", "a", who=who.format(1001))]
    assert news(past, [ev("get", "secrets", "pr-1002", "a", who=who.format(1002), day=20)]) == []
    assert news(past, [ev("get", "secrets", "pr-12", "a", who=who.format(12), day=20)])
    # The numbered namespace of somebody else is not its own.
    assert news(past, [ev("get", "secrets", "pr-1001", "a", who=who.format(1002), day=20)]) == [
        ("medium", "reads secrets in pr-1001")]  # fmt: skip
    assert news(past, [ev("list", "secrets", "pr-1001", who=who.format(1002), day=20)]) == [
        ("high", "reads all secrets in pr-1001")]  # fmt: skip
    # A person is not shaped.
    past = [*USUAL, ev("get", "pods/exec", "shop", "a", who="u1001")]
    assert news(past, [ev("get", "pods/exec", "shop", "a", who="u1002", day=20)])


def test_what_never_succeeded_until_now() -> None:
    for code in (400, 403, 404, 422, 500):
        past = [*USUAL, ev("list", "secrets", code=code)]
        assert said(past, [ev("list", "secrets", day=20, code=403)])["verdict"] == "ok"
        r = said(past, [ev("list", "secrets", day=20)])
        assert r["findings"][0]["severity"] == "high"
        assert "it never succeeded until now" in r["findings"][0]["new"][0]["why"]
    forbid = {"annotations": {"authorization.k8s.io/decision": "forbid"}}
    assert news(USUAL, [ev("list", "secrets", day=20, **forbid)])[0][0] == "medium"


def test_somebody_who_tries_what_it_can() -> None:
    tries = [("create", "pods", "shop"), ("get", "secrets", "shop", "a"), ("create", "secrets", "shop", "a"),
             ("patch", "nodes", "", "n1"), ("patch", "deployments.apps", "shop", "a")]  # fmt: skip
    log = [ev(*t, day=20, code=403) for t in tries]
    assert said(USUAL, log[:4])["verdict"] == "ok" and len(said(USUAL, log[:4])["near"]) == 4
    r = said(USUAL, log)
    (new,) = r["findings"][0]["new"]
    assert r["verdict"] == "at-risk" and r["near"] == [] and len(new["names"]) == 5
    assert new["what"] == "tried what it may not do" and new["severity"] == "medium"
    # Over two days as well, and not when they succeeded or were there already.
    past = firstseen.learn(map(json.dumps, USUAL))
    r, past = firstseen.report(past, map(json.dumps, log[:4]))
    r, past = firstseen.report(firstseen.learn(firstseen.save(past).splitlines()), [json.dumps(log[4])])
    assert r["verdict"] == "at-risk" and r["findings"][0]["new"][0]["what"] == "tried what it may not do"
    # Accepted, it begins from nothing.
    key = (r["findings"][0]["acceptAs"],)
    r, past = firstseen.report(past, [json.dumps(ev("list", "pods", "build", day=21))], key)
    assert r["verdict"] == "ok" and past.of(CI).told == set() and past.open == {}
    r, past = firstseen.report(past, [json.dumps(ev("patch", "nodes", "", "n2", day=22, code=403))])
    assert r["verdict"] == "ok" and len(r["near"]) == 1
    assert firstseen.report(past, map(json.dumps, log))[0]["near"] == []
    assert said(USUAL, [{**x, "responseStatus": {"code": 409}} for x in log])["verdict"] == "ok"
    many = [*USUAL, *(ev("create", "deployments.apps", f"n-{c}", "a") for c in "abcde"),
            *(ev("get", "pods/log", f"n-{c}", "a") for c in "bcdef")]  # fmt: skip
    logs = [ev("get", "pods/log", f"x-{c}", "a", day=20) for c in "abcdefg"]
    assert said(many, logs)["verdict"] == "ok" and said(many, [ev("get", "pods/log", "x", "a", day=20, code=403)]
                                                        )["verdict"] == "ok"  # fmt: skip
    # What the table does not judge counts when it is refused.
    look = [ev("list", k, day=20, code=403, who="eve") for k in ("nodes", "namespaces", "pods", "services", "events")]
    assert said(USUAL, look[:4])["verdict"] == "ok"
    r = said(USUAL, look)
    assert news(USUAL, look) == [("medium", "tried what it may not do")]
    assert r["findings"][0]["new"][0]["names"][0] == "reads all events of every namespace" and r["otherNew"] == {}
    # One that is let in later in the same log is named beside it.
    later = [{**x, "responseStatus": {"code": 200}} for x in look[:2]]
    assert said(USUAL, [*look, *later])["otherNew"] == {"eve": ["reads all namespaces", "reads all nodes"]}
    # Nobody can say that they are new when the past holds no reads, or nothing.
    assert said([ev("create", "configmaps", "build", "a")], look)["findings"] == []
    assert said([], look)["findings"] == [] == said([], log)["findings"]
    past = firstseen.learn([json.dumps(ev("create", "configmaps", "build", "a"))])
    one, past = firstseen.report(past, map(json.dumps, look))
    one, past = firstseen.report(past, [json.dumps(ev("create", "pods", "shop", day=21, code=403, who="eve"))])
    assert one["findings"] == [] and len(one["near"]) == 1
    key = (r["findings"][0]["acceptAs"],)
    # Over days as well, in a mix with what the table knows, and not when each is there already.
    past = firstseen.learn(map(json.dumps, USUAL))
    r, past = firstseen.report(past, map(json.dumps, look[:3]))
    r, past = firstseen.report(firstseen.learn(firstseen.save(past).splitlines()), map(json.dumps, look[:3]))
    assert r["verdict"] == "ok" and r["otherNew"] == {}
    mixed = [look[3], ev("create", "pods", "shop", day=21, code=403, who="eve")]
    r, past = firstseen.report(past, map(json.dumps, mixed))
    assert r["verdict"] == "at-risk" and r["near"] == [] and len(r["findings"][0]["new"][0]["names"]) == 2
    assert said(USUAL, look, key)["verdict"] == "ok"
    assert said(USUAL, [*look, ev("list", "jobs.batch", day=20, code=403, who="eve")], key)["verdict"] == "at-risk"


def test_acting_as_somebody_else() -> None:
    boss = {"impersonatedUser": {"username": "admin", "groups": ["system:masters", "system:authenticated"]}}
    get = ("get", "configmaps", "build", "settings")
    assert news(USUAL, [ev(*get, day=20, **boss)]) == [("high", "acts as admin in system:masters")]
    assert news([*USUAL, ev(*get, **boss)], [ev(*get, day=20, **boss)]) == []
    # The API server names whom somebody acts as when it let that be, whatever comes of the request.
    for code in (403, 404):
        assert ("high", "acts as admin in system:masters") in news(USUAL, [ev(*get, day=20, code=code, **boss)])
    assert news(USUAL, [ev(*get, day=20, impersonatedUser={"username": "eve"})]) == [("medium", "acts as eve")]

    def scoped(scope: str) -> Obj:
        return {"impersonatedUser": {"username": "eve", "extra": {"scopes.authorization.openshift.io": [scope]}}}

    past = [*USUAL, ev(*get, **scoped("user:info"))]
    assert news(past, [ev(*get, day=20, **scoped("user:info"))]) == []
    assert news(past, [ev(*get, day=20, **scoped("user:full"))])[0][0] == "medium"


def test_somebody_who_stands_before_the_api_server_for_others() -> None:
    get, front = ("get", "configmaps", "build", "settings"), "system:serviceaccount:cattle:rancher"

    def through(name: str, *what: str, day: int = 1, groups: tuple[str, ...] = ()) -> Obj:
        return ev(*what, who=front, day=day, impersonatedUser={"username": name, "groups": list(groups)})

    past = [*USUAL, *(through(f"u{i}", *get) for i in range(60)), through("alice", "get", "pods/exec", "prod", "a")]
    assert news(past, [through("new", *get, day=20)]) == [("near", "acts as new")]
    assert news(past, [through("eve", *get, day=20, groups=("kubeadm:cluster-admins",))]) == [
        ("high", "acts as eve in kubeadm:cluster-admins")]  # fmt: skip
    assert news(past, [through("eve", *get, day=20, groups=("system:masters",))]) == [
        ("high", "acts as eve in system:masters")]  # fmt: skip
    once = firstseen.learn(map(json.dumps, past))
    for near in (1, 0):
        r, once = firstseen.report(once, [json.dumps(through("new", *get, day=20))])
        assert r["verdict"] == "ok" and len(r["near"]) == near
    # What one did through it is not what another one does.
    assert news(past, [through("alice", "get", "pods/exec", "prod", "a", day=20)]) == []
    assert news(past, [through("u1", "get", "pods/exec", "prod", "a", day=20)]) == [("high", "opens pods/exec in prod")]
    assert news(past, [ev("get", "pods/exec", "prod", "a", who=front, day=20)]) == [("high", "opens pods/exec in prod")]


@pytest.mark.parametrize(("agent", "by_hand"), [
    ("kubectl/v1.37.1 (linux/amd64)", True), ("curl/8.5.0", True), ("kubectl1.35/v1", True), ("oc/4.20", True),
    ("python-requests/2.32", True), ("Wget/1.21", True), ("app/2", False), ("kubectl-watcher/1", False), ("", False),
])  # fmt: skip
def test_the_login_of_an_application_in_a_tool_for_people(agent: str, by_hand: bool) -> None:
    one = ev("list", "pods", "build", day=20, userAgent=agent)
    assert news(USUAL, [one]) == ([("medium", f"comes with {firstseen._program(one)}")] if by_hand else [])
    assert news([*USUAL, ev("list", "pods", "build", userAgent=agent)], [one]) == []
    node = ev("get", "nodes", "", "n1", who="system:node:n1")
    assert bool(news([*USUAL, node], [{**node, "userAgent": agent}])) is by_hand
    # A person may use what they like.
    past = [*USUAL, ev("list", "pods", "build", who="alice")]
    assert news(past, [{**one, "user": {"username": "alice"}}]) == []


def test_a_login_with_other_groups() -> None:
    def alice(*groups: str, day: int = 1) -> Obj:
        return ev(
            "list", "pods", "shop", day=day, user={"username": "alice", "groups": ["system:authenticated", *groups]}
        )

    past = [*USUAL, alice("dev")]
    assert news(past, [alice("dev", day=20)]) == []
    assert news(past, [alice("dev", "system:masters", day=20)]) == [("high", "logs in as a member of system:masters")]
    assert news(past, [alice("ops", day=20)]) == [("near", "logs in as a member of ops")]
    learned = firstseen.learn(map(json.dumps, past))
    _, learned = firstseen.report(learned, [json.dumps(ev("list", "pods", "shop", day=20))])
    assert learned.of("alice").groups == {"dev"}
    both = firstseen.learn(firstseen.save(learned).splitlines(), past=firstseen.learn([json.dumps(alice("sre"))]))
    assert both.of("alice").groups == {"dev", "sre"}
    assert news([*USUAL, alice("system:masters")], [alice("system:masters", day=20)]) == []
    known = firstseen.learn(map(json.dumps, past))
    for near in (1, 0):
        r, known = firstseen.report(known, [json.dumps(alice("ops", day=20))])
        assert r["verdict"] == "ok" and len(r["near"]) == near
    fresh = firstseen.learn(map(json.dumps, USUAL))
    for day in (20, 21):  # and what it came with first is no news after that
        r, fresh = firstseen.report(fresh, [json.dumps(alice("ops", day=day))])
        assert r["verdict"] == "ok" and r["near"] == []
    # Of somebody who is new only what gives rights by itself is said.
    assert news(USUAL, [alice("ops", day=20)]) == []
    for group in ("system:masters", "system:cluster-admins", "kubeadm:cluster-admins"):
        assert news(USUAL, [alice(group, day=20)]) == [("high", f"logs in as a member of {group}")]
    itself = ev("list", "pods", user={"username": "system:apiserver", "groups": ["system:masters"]}, day=20)
    assert news(USUAL, [itself]) == []


def test_what_is_answered_without_a_login() -> None:
    nobody = "system:anonymous"
    assert news(USUAL, [ev("list", "pods", who=nobody, day=20)]) == [("high", "reads all pods of every namespace")]
    assert news(USUAL, [ev("list", "pods", who=nobody, day=20, code=403)]) == []
    assert news(USUAL, [ev("list", "pods", who=nobody, day=20, code=500)]) == []
    assert news(USUAL, [ev("get", "", who=nobody, day=20)]) == []


def test_what_is_close_to_it_is_said_once() -> None:
    past = firstseen.learn(map(json.dumps, [*USUAL, ev("get", "secrets", "build", "a")]))
    for near in (1, 0):
        r, past = firstseen.report(past, [json.dumps(ev("get", "secrets", "build", "b", day=20))])
        assert r["verdict"] == "ok" and len(r["near"]) == near
        assert not near or "told once" in firstseen.text(r)
        assert past.of(CI).done["read", "secrets", ""] == {"build": {"a"}}
        past = firstseen.learn(firstseen.save(past).splitlines())


def test_what_may_have_been_done_is_not_covered_by_what_was_not() -> None:
    pod = ("create", "pods", "shop")
    for before in (403, 409):
        r = said([*USUAL, ev(*pod, code=before)], [ev(*pod, day=20, code=504)])
        assert r["findings"][0]["severity"] == "medium" and "may be done" in r["findings"][0]["new"][0]["why"]
    past = firstseen.learn(map(json.dumps, [*USUAL, ev(*pod, code=500)]))
    past = firstseen.learn(firstseen.save(past).splitlines())
    r, past = firstseen.report(past, map(json.dumps, [ev(*pod, day=20, code=x) for x in (500, 504, 403, 409)]))
    assert r["verdict"] == "ok" and r["near"] == []
    r = said([*USUAL, ev(*pod, code=500)], [ev(*pod, day=20)])
    assert r["findings"][0]["new"][0]["why"].endswith("the answer was an error of the server until now")
    # An error gives nothing out.
    r = said(USUAL, [ev("list", "secrets", day=20, code=503)])
    assert r["findings"][0]["severity"] == "medium" and r["findings"][0]["new"][0]["why"].endswith("did not succeed")


def test_an_answer_that_came_through_an_open_proxy() -> None:
    way = ("get", "services/proxy", "shop", "grafana")
    let = {"annotations": {"authorization.k8s.io/decision": "allow"}}
    for code in (401, 403, 404, 502):
        assert news(USUAL, [ev(*way, day=20, code=code, **let)]) == [("medium", "opens services/proxy in shop")]
    assert news(USUAL, [ev(*way, day=20, code=403)])[0][0] == "near"
    # Elsewhere such a code is an answer of the API server: a guard refused what the roles allow.
    assert news(USUAL, [ev("create", "pods", "shop", day=20, code=403, **let)])[0][0] == "near"


def test_only_what_was_printed_is_taken_for_told(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(firstseen, "_PRINTED", 40)
    kinds = [f"k{chr(97 + i // 26)}{chr(97 + i % 26)}.example.com" for i in range(60)]
    log = [ev("list", k, day=20, who=w) for k in kinds for w in ("a", "b")] + [ev("create", "zz.example.com", day=20)]
    few = [ev("list", "a.example.com", day=20, who=w) for w in ("a", "b")] + [ev("list", "b.example.com", day=20),
           *(ev("create", "y.example.com", day=20, who=w) for w in ("a", "b"))]  # fmt: skip
    order = [k["what"] for k in said(USUAL, few)["otherKinds"]]
    assert order == ["create y.example.com", "reads all b.example.com", "reads all a.example.com"]
    past = firstseen.learn(map(json.dumps, USUAL))
    r, past = firstseen.report(past, map(json.dumps, log))
    out = firstseen.text(r)
    # What changes something comes first, and what few did.
    assert "not in the table of what is judged here: create zz.example.com, " in out
    assert "and 21 more, in --format json, and told again if they happen again" in out and len(r["otherKinds"]) == 61
    r, past = firstseen.report(past, map(json.dumps, log))
    assert len(r["otherKinds"]) == 21 and " more, in --format json" not in firstseen.text(r)
    assert firstseen.report(past, map(json.dumps, log))[0]["otherKinds"] == []
    past = firstseen.learn(map(json.dumps, [*USUAL, *(ev("get", "secrets", f"n{k[1:3]}", "a") for k in kinds)]))
    log = [ev("get", "secrets", f"n{k[1:3]}", "b", day=20) for k in kinds] + [
        ev("create", "secrets", "build", "a", day=20, code=403)]  # fmt: skip
    r, past = firstseen.report(past, map(json.dumps, log))
    assert len(r["near"]) == 61 and r["near"][0]["what"] == "create secrets in build"
    assert "and 21 more, in --format json, and told again if they happen again" in firstseen.text(r)
    assert len(firstseen.report(past, map(json.dumps, log))[0]["near"]) == 21


def test_only_names_that_were_printed_are_taken_for_told() -> None:
    names = [f"s{chr(97 + i // 26)}{chr(97 + i % 26)}" for i in range(45)]
    past = firstseen.learn(map(json.dumps, [*USUAL, ev("get", "secrets", "build", "one")]))
    log = [ev("get", "secrets", "build", n, day=20) for n in names]
    r, past = firstseen.report(past, map(json.dumps, log))
    assert "build/sbn and 5 more)" in firstseen.text(r)
    r, past = firstseen.report(past, map(json.dumps, log))
    assert r["near"][0]["names"] == [f"build/{n}" for n in names[40:]]


def test_a_guard_that_is_rolled_out_is_no_news() -> None:
    node, part = "system:node:n1", "system:serviceaccount:kube-system:{}"

    def rollout(day: int, mark: str) -> list[Obj]:
        return [ev("patch", "pods/status", "falco", f"falco-{mark}", who=node, day=day),
                ev("create", "pods/binding", "falco", f"falco-{mark}", who="system:kube-scheduler", day=day),
                ev("create", "pods", "falco", who=part.format("daemon-set-controller"), day=day),
                ev("delete", "pods", "falco", f"falco-{mark}", who=part.format("daemon-set-controller"), day=day),
                ev("create", "replicasets.apps", "kyverno", f"kyverno-{mark}", who=part.format("deployment-controller"),
                   day=day), ev("update", "deployments.apps/status", "kyverno", "kyverno", who=part.format(
                       "deployment-controller"), day=day)]  # fmt: skip

    r = said([*USUAL, *rollout(1, "abcde")], rollout(20, "vwxyz"))
    assert r["verdict"] == "ok" and r["near"] == [] and r["otherNew"] == {}


def test_what_was_refused_is_said_once() -> None:
    past = firstseen.learn(map(json.dumps, USUAL))
    for near in (1, 0):
        r, past = firstseen.report(past, [json.dumps(ev("create", "pods", "shop", day=20, code=403))])
        assert r["verdict"] == "ok" and len(r["near"]) == near
    r, past = firstseen.report(past, [json.dumps(ev("create", "pods", "shop", day=20))])
    assert r["findings"][0]["new"][0]["why"].endswith("it never succeeded until now")


def test_nothing_is_learned_in_silence() -> None:
    # One more namespace each day makes nobody known everywhere, unless somebody accepted each.
    past = firstseen.learn(map(json.dumps, [*USUAL, ev("get", "secrets", "build", "a")]))
    for day, ns in enumerate("abcdefgh", 2):
        r, past = firstseen.report(past, [json.dumps(ev("get", "secrets", f"pay-{ns}", "db", day=day))])
        assert r["verdict"] == "at-risk" and len(r["findings"][0]["new"]) == day - 1
    # Scaling elsewhere, which nobody judges, is no leave to scale a guard away.
    past = firstseen.learn(map(json.dumps, USUAL))
    r, past = firstseen.report(past, [json.dumps(ev("patch", "deployments.apps/scale", f"dev-{c}", "a", day=2))
                                      for c in "abcdef"])  # fmt: skip
    assert r["verdict"] == "ok"
    for ns in ("kyverno", "falco", "gatekeeper-system"):
        r, _ = firstseen.report(past, [json.dumps(ev("patch", "deployments.apps/scale", ns, "a", day=3))])
        assert r["findings"][0]["severity"] == "high"
    wide = [*USUAL, *(ev("delete", "daemonsets.apps", f"n-{c}", "a") for c in "abcdef")]
    assert news(wide, [ev("delete", "daemonsets.apps", "falco", "a", day=20)])[0][0] == "high"
    wide = [*USUAL, *(ev("patch", "deployments.apps", f"n-{c}", "a") for c in "abcdef")]
    assert news(wide, [ev("patch", "deployments.apps", "kyverno", "a", day=20)])[0][0] == "high"
    assert news(wide, [ev("patch", "deployments.apps", "n-x", "a", day=20)]) == [
        ("near", "patch deployments.apps in n-x")
    ]
    # Nor where a guard runs under its own name in some other namespace.
    wide = [*USUAL, *(ev("delete", "daemonsets.apps", f"n-{c}", "a") for c in "abcdef"),
            ev("delete", "daemonsets.apps", "monitoring", "node-exporter")]  # fmt: skip
    assert news(wide, [ev("delete", "daemonsets.apps", "monitoring", "falco", day=20)])[0][0] == "high"


def test_an_account_that_never_asked_for_anything() -> None:
    # Every pod gets the token of `default`, and hardly any uses it.
    for one in (("create", "cronjobs.batch", "shop", "back"), ("create", "pods", "shop", "evil"),
                ("get", "secrets", "shop", "root"), ("create", "pods/portforward", "shop", "a")):  # fmt: skip
        assert news(USUAL, [ev(*one, who="system:serviceaccount:shop:default", day=20)])[0][0] == "medium"


def test_a_watch_belongs_to_the_day_it_began() -> None:
    from kube_noob.containment.runtime import parse_time

    watch = {**ev("watch", "secrets", day=2), "stageTimestamp": "2026-12-20T00:10:00Z"}
    past = firstseen.learn(map(json.dumps, USUAL))
    r, _ = firstseen.report(past, map(json.dumps, [watch, ev("list", "pods", "build", day=20)]), (),
                            parse_time("2026-12-20T00:00:00Z"))  # fmt: skip
    assert r["verdict"] == "ok" and r["log"]["events"] == 1 and r["notDetermined"] == []
    # With a time that divides one log, what both say of that moment is no trouble.
    late = firstseen.learn(map(json.dumps, [*USUAL, ev("list", "pods", "build", day=19)]))
    slow = {**ev("list", "pods", "build", day=18), "requestReceivedTimestamp": None}
    r, _ = firstseen.report(late, [json.dumps(slow), json.dumps(USUAL[0])], (), parse_time("2026-12-18T00:00:00Z"))
    assert r["notDetermined"] == []


def test_an_account_that_is_not_in_the_past() -> None:
    r = said(USUAL, [ev("get", "pods/exec", "shop", "a", who="eve", day=20)])
    assert r["findings"][0]["title"] == "eve: 1 thing that it never did before (it is not in the past)"
    assert said(USUAL, [ev("list", "pods", "shop", who="eve", day=20)])["verdict"] == "ok"
    assert said(USUAL, [{**ev("list", "secrets", day=20), "user": {}}])["findings"][0]["objects"] == ["nobody"]


# ------------------------------------------------------------------------------------------------- the answer


def test_what_is_accepted_is_what_was_shown() -> None:
    log = [ev("get", "pods/exec", "shop", "a", day=20), ev("list", "secrets", day=20)]
    r = said(USUAL, log)
    assert detections.exit_code(r) == 1 and [n["severity"] for n in r["findings"][0]["new"]] == ["high", "high"]
    key = (r["findings"][0]["acceptAs"],)
    assert said(USUAL, log, key)["verdict"] == "ok"
    more = (ev("create", "pods", "shop", day=20), ev("get", "pods/exec", "other", "a", day=20),
            ev("get", "pods/exec", "shop", "b", day=20))  # fmt: skip
    for one in more:
        r = said(USUAL, [*log, one], key)
        assert r["verdict"] == "at-risk" and "nothing here is accepted as" in str(r["notDetermined"])
    assert said(USUAL, [{**x, "user": {"username": "eve"}} for x in log], key)["verdict"] == "at-risk"
    # Every name is said, and is part of the key.
    bind = [ev("create", f"clusterrolebindings.{RBAC}", "", n, day=20) for n in ("view", "evil")]
    assert "(view, evil), 2 times" in firstseen.text(said(USUAL, bind))
    key = (said(USUAL, bind[:1])["findings"][0]["acceptAs"],)
    assert said(USUAL, bind, key)["verdict"] == "at-risk"


def test_lines_of_one_request_are_one_time() -> None:
    one = ev("get", "pods/exec", "shop", "a", day=20)
    r = said(USUAL, [{**one, "stage": "RequestReceived", "responseStatus": None}, {**one, "stage": "ResponseStarted"},
                     one])  # fmt: skip
    assert r["findings"][0]["new"][0]["times"] == 1 and r["findings"][0]["new"][0]["auditIDs"] == [one["auditID"]]
    assert r["notDetermined"] == []
    later = {**one, "auditID": "b", "requestReceivedTimestamp": "2026-12-21T10:00:00Z"}
    for order in ([one, later], [later, one]):
        (new,) = said(USUAL, order)["findings"][0]["new"]
        assert new["first"].startswith("2026-12-20") and new["times"] == 2
    # What was only asked for is not known to have been let in.
    early = {**ev("list", "secrets", day=20), "stage": "RequestReceived", "responseStatus": None}
    late = {**early, "stage": "ResponseComplete", "responseStatus": {"code": 403}}
    assert news(USUAL, [early, late]) == [("medium", "reads all secrets of every namespace")]
    assert news([*USUAL, early], [ev("list", "secrets", day=20)])
    r = said(USUAL, [early])
    assert r["verdict"] == "not-determined"
    assert r["notDetermined"][0]["what"] == (f"the log does not hold the answer to 1 request: {CI}: reads all secrets "
                                             "of every namespace")  # fmt: skip
    # All of them are said, and the lines of two files can come in any order.
    more = {**ev("get", "pods/portforward", "shop", "a", day=20), "stage": "RequestReceived", "responseStatus": None}
    r = said(USUAL, [early, more])
    assert len(r["notDetermined"][0]["all"]) == 2 and "portforward" in r["notDetermined"][0]["what"]
    assert said(USUAL, [late, early])["notDetermined"] == []
    assert said([*USUAL, ev("list", "secrets")], [early, ev("list", "pods", "build", day=20)])["verdict"] == "ok"


def test_what_cannot_be_judged() -> None:
    # A past that writes no reads down
    bare = [ev("create", "configmaps", "build", "a")]
    log = [ev("list", "secrets", day=20), ev("get", "pods", "a", day=20)]
    r = said(bare, log)
    assert r["verdict"] == "not-determined" and r["notDetermined"][0]["what"].endswith(
        f"these are not judged: {CI}: reads all secrets of every namespace")  # fmt: skip
    assert r["otherNew"] == {CI: ["reads pods in a"]}
    # Once that is accepted they are written down, and judged from then on.
    past = firstseen.learn(map(json.dumps, bare))
    key = (r["notDetermined"][0]["acceptAs"],)
    assert said(bare, [*log, ev("get", "secrets", "a", "a", day=20)], key)["verdict"] == "not-determined"
    r, past = firstseen.report(past, map(json.dumps, log), key)
    assert r["verdict"] == "ok" and past.reads
    r, past = firstseen.report(past, map(json.dumps, [*log, ev("list", "secrets", who="eve", day=21)]))
    assert [f["objects"] for f in r["findings"]] == [["eve"]]
    # Two logs of the same days: what is new is new, and what the past took from the log itself is said.
    old = [*USUAL, ev("list", "pods", "build", day=9)]
    assert said(old, [ev("list", "secrets", day=5)])["verdict"] == "at-risk"
    r = said([*old, ev("list", "secrets", day=5)], [ev("list", "secrets", day=5), ev("list", "pods", "build", day=20)])
    assert (
        r["verdict"] == "not-determined"
        and "1 line of the log from the time of the past" in r["notDetermined"][0]["what"]
    )
    watch = {**ev("watch", "pods", "build", day=9), "requestReceivedTimestamp": "2026-12-08T10:00:00Z",
             "stageTimestamp": "2026-12-10T00:00:00Z"}  # fmt: skip
    assert said(old, [watch])["verdict"] == "ok"
    assert "holds no audit event" in str(said(USUAL, [])["notDetermined"])
    r = said([], [ev("list", "secrets", day=20)])
    assert r["verdict"] == "not-determined" and r["findings"] == [] and "the past holds no" in str(r["notDetermined"])
    # A log that writes none down, when the past does
    writes = [ev("update", "configmaps", "build", "a", day=20) for _ in range(100)]
    assert said(bare, writes)["verdict"] == "ok"
    assert "holds no read of anybody" in str(said(USUAL, writes)["notDetermined"])
    assert said(USUAL, writes[:99])["verdict"] == "ok"
    assert "no read of anybody" not in str(said(USUAL, [*writes, ev("list", "secrets", day=20)])["notDetermined"])
    admin = {"category": "kube-audit-admin", "properties": {"log": json.dumps(writes[0])}}
    assert "leaves out every get and list" in str(said(USUAL, [admin])["notDetermined"])
    page = {"events": [{"message": json.dumps(writes[0])}], "nextToken": "more"}
    assert "one page of a longer answer" in str(said(USUAL, [page])["notDetermined"])
    r, _ = firstseen.report(firstseen.learn(map(json.dumps, USUAL)), [json.dumps(writes[0]), "no json"])
    assert "1 line of the log cannot be read" in str(r["notDetermined"])
    no_time = {**ev("list", "secrets", day=20), "requestReceivedTimestamp": None, "stageTimestamp": None}
    assert said(USUAL, [no_time])["verdict"] == "at-risk"
    r, _ = firstseen.report(firstseen.learn([*map(json.dumps, USUAL), "no json"]), [json.dumps(USUAL[0])])
    assert "1 line of the past could not be read" in firstseen.text(r)


def test_strange_values_are_no_crash() -> None:
    for value in (None, [], {}, "x", 5, [[None]], {"a": []}):
        for key in ("user", "objectRef", "responseStatus", "impersonatedUser", "sourceIPs", "userAgent", "annotations",
                    "requestURI", "stage"):  # fmt: skip
            odd = {**ev("list", "secrets", day=20), key: value}
            firstseen.text(said([*USUAL, odd], [odd]))
    dirty = ev("get", "pods/exec", "shop", "a\x1b[2J", who="eve\x1b[2J", day=20)
    assert "\x1b" not in firstseen.text(said(USUAL, [dirty]))


# ------------------------------------------------------------------------------------------------- keeping the past


def test_what_was_saved_says_the_same() -> None:
    _, tapes = detections.recordings()
    past = firstseen.learn(json.dumps(x) for t in tapes if not t.attack for x in t.lines)
    boss = {"impersonatedUser": {"username": "admin", "groups": ["system:masters"]}}
    more = [ev("get", "pods/exec", "shop", "a", code=403), ev("get", "pods", "a", "a", **boss),
            ev("get", "pods", "a", "a", user={"username": "alice", "groups": ["ops"]})]  # fmt: skip
    firstseen.learn(map(json.dumps, more), past=past)
    assert firstseen.learn(firstseen.save(past).splitlines(keepends=True)) == past
    for t in tapes:
        lines = [json.dumps(x) for x in t.lines]
        one, after = firstseen.report(firstseen.learn(firstseen.save(past).splitlines()), lines)
        again = firstseen.learn(firstseen.save(after).splitlines())
        assert again == after and bool(after.open) is bool(one["findings"])
        # Whatever came with an open finding is none of the past.
        for f in one["findings"]:
            k = after.of(f["objects"][0])
            for n in after.open[f["objects"][0]].values():
                for kind, *rest in n.keys:
                    held = {"as": k.acted, "with": k.programs, "in": k.groups}.get(kind)
                    if held is None:
                        assert not k.has((rest[0], rest[1], rest[2]), (rest[3], rest[4]), rest[5])
                    else:
                        assert rest[0] not in held
    head = firstseen.save(past).splitlines()[0]
    for bad in ('{"kube-noob first-seen": 2}', '{"kube-noob first-seen": 1}', head + "\n{}", head + "\n[]",
                head + '\n{"open": "a", "level": "none"}', head + '\n{"open": "a", "thing": "t", "level": "high", '
                '"what": "", "why": "", "first": "", "names": [], "keys": [["deed"]], "audits": []}'):  # fmt: skip
        with pytest.raises(ConfigError, match="cannot be read"):
            firstseen.learn(bad.splitlines())
    with pytest.raises(ConfigError, match="in the middle of a log"):
        firstseen.learn([json.dumps(USUAL[0]), *firstseen.save(past).splitlines()])
    assert firstseen.learn(["\ufeff" + head, *firstseen.save(past).splitlines()[1:]]) == past
    # Two of them, and a log beside them, add up.
    both = firstseen.learn(firstseen.save(past).splitlines(), past=firstseen.learn(map(json.dumps, [
        ev("list", "secrets", day=2), *more])))  # fmt: skip
    assert both.lines == past.lines + 4 and both.of(CI).acted == past.of(CI).acted
    other = {"impersonatedUser": {"username": "bob"}}
    third = firstseen.learn(map(json.dumps, [ev("get", "pods", "a", "a", **other)]))
    firstseen.learn(firstseen.save(past).splitlines(), past=third)
    assert third.of(CI).acted == {"bob", "admin in system:masters"}
    early = firstseen.learn(map(json.dumps, [ev("list", "pods", "build", day=9)]))
    firstseen.learn(map(json.dumps, [ev("list", "pods", "build", day=5)]), past=early)
    assert early.of(CI).first.startswith("2026-12-05")
    new = firstseen.learn(firstseen.save(early).splitlines(), past=firstseen.learn([json.dumps(ev("get", "", day=2))]))
    assert new.of(CI).first.startswith("2026-12-02") and new.of(CI).last.startswith("2026-12-09")
    third.unread = 3
    assert firstseen.learn(firstseen.save(third).splitlines()).unread == 3
    assert both.of(CI).has(("read all", "secrets", ""), ("*", ""), "done") and both.first == past.first


def test_an_open_finding_is_told_until_it_is_accepted() -> None:
    past = firstseen.learn(map(json.dumps, USUAL))
    boss = {"impersonatedUser": {"username": "admin", "groups": ["system:masters"]}}
    one = [ev("get", "pods/exec", "shop", "a", day=2, userAgent="kubectl/1", **boss), ev("list", "nodes", day=2)]
    r, past = firstseen.report(past, map(json.dumps, one))
    who = f"{CI} acting as admin in system:masters"
    assert sorted(f["objects"][0] for f in r["findings"]) == [CI, who]
    keys = tuple(f["acceptAs"] for f in r["findings"])
    # A day on which nothing of it happens
    quiet = [ev("list", "pods", "build", day=3), ev("list", "nodes", day=3)]
    past = firstseen.learn(firstseen.save(past).splitlines())
    r, past = firstseen.report(past, map(json.dumps, quiet))
    assert past.first and past.last and past.taken
    assert (past.first.day, past.last.day, past.taken.day) == (1, 3, 1)
    assert r["verdict"] == "at-risk" and r["otherNew"] == {} and tuple(f["acceptAs"] for f in r["findings"]) == keys
    assert not any(n["inThisLog"] for f in r["findings"] for n in f["new"]) and "open since then" in firstseen.text(r)
    # Another thing by the same account joins it, and what was accepted before is not that.
    r, _ = firstseen.report(firstseen.learn(firstseen.save(past).splitlines()),
                            [json.dumps(ev("list", "secrets", day=4))], keys)  # fmt: skip
    assert [(f["objects"][0], len(f["new"]), f["accepted"]) for f in r["findings"] if not f["accepted"]] == [
        (CI, 3, False)]  # fmt: skip
    # The same log again, with what the report printed
    r, past = firstseen.report(past, map(json.dumps, quiet), keys)
    assert r["verdict"] == "ok" and past.open == {}
    r, _ = firstseen.report(past, map(json.dumps, one))
    assert r["verdict"] == "ok" and r["findings"] == r["near"] == []


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    line = ["posture", "first-seen"]
    old, new, kept = tmp_path / "old.log", tmp_path / "new.log", tmp_path / "past.json"
    old.write_text("\n".join(map(json.dumps, USUAL)))
    new.write_text("\n".join(json.dumps(ev("get", "pods/exec", "shop", "a", day=20)) for _ in range(2)))
    assert cli.main([*line, "--past", str(old), "--save", str(kept)]) == 0
    assert "what 1 account did in 2 lines" in capsys.readouterr().out and kept.stat().st_mode & 0o777 == 0o600
    daily = [*line, "--past", str(kept), "--log", str(new), "--save", str(kept)]
    assert cli.main(daily) == 1
    out = capsys.readouterr().out
    assert "opens pods/exec in shop (shop/a), 2 times: runs a command in a container" in out
    assert "less than a week" in out
    key = out.split("--accept ")[1].split()[0]
    assert cli.main([*daily, "--accept", key]) == 0
    capsys.readouterr()
    assert cli.main(daily) == 0
    capsys.readouterr()
    both = tmp_path / "both.log"
    both.write_text(old.read_text() + "\n" + new.read_text())
    since = ["--since", "2026-12-10T00:00:00Z"]
    for past in ([], ["--past", str(both)], ["--past", str(old)]):
        assert cli.main(["--format", "json", *line, "--log", str(both), *past, *since]) == 1
        r = json.loads(capsys.readouterr().out)
        assert r["past"]["events"] == 2 and r["log"]["events"] == 2 and r["notDetermined"] == []
    no_time = {**ev("list", "secrets"), "requestReceivedTimestamp": None, "stageTimestamp": None}
    both.write_text(both.read_text() + "\n" + json.dumps(no_time))  # nobody knows on which side it is
    assert cli.main(["--format", "json", *line, "--log", str(both), *since]) == 1
    assert "reads all secrets" in str(json.loads(capsys.readouterr().out)["findings"])
    both.write_text(old.read_text() + "\n" + new.read_text())
    edge = json.loads(new.read_text().split("\n")[0])["requestReceivedTimestamp"]  # that very moment is of the log
    assert cli.main(["--format", "json", *line, "--log", str(both), "--since", edge]) == 1
    assert json.loads(capsys.readouterr().out)["log"]["events"] == 2
    empty, link = tmp_path / "empty.log", tmp_path / "link.json"
    empty.write_text("")
    link.symlink_to(kept)
    for wrong in ([], ["--log", str(new)], ["--past", str(old)], ["--log", "-", *since],
                  ["--log", str(new), "--since", "soon"], ["--past", str(old), "--save", str(old)],
                  ["--past", str(empty), "--save", str(tmp_path / "x")],
                  ["--past", str(kept), "--log", str(new), *since],
                  ["--past", str(old), "--log", str(new), "--save", str(link)],
                  ["--past", str(old), "--log", str(new), "--save", str(tmp_path)],
                  ["--past", str(old), "--log", str(new), "--save", str(tmp_path / "no" / "x")]):  # fmt: skip
        assert cli.main([*line, *wrong]) == 2, wrong
        capsys.readouterr()


def test_a_log_with_many_names_is_read_in_time() -> None:
    spaces = [f"ns-{'b' * (i % 7)}{chr(97 + i % 26)}{i % 10}" for i in range(3000)]
    lines = [json.dumps(ev("get", "secrets", ns, f"s{i}", who="system:node:n")) for i, ns in enumerate(spaces)]
    past = firstseen.learn(lines)
    assert len(firstseen.save(past)) < 200_000
    paths = firstseen.learn(
        json.dumps(ev("get", "", who="system:anonymous", code=403, requestURI=f"/x{i}/y")) for i in range(3000)
    )
    assert len(paths.of("system:anonymous").failed) == 1
