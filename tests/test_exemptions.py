"""`kube-noob policy exemptions`: who each policy exemption lets through (G615).

`scripts/exemption_kind_test.py` compares `covers` with a real Kyverno in CI; these hold the reading of the files."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import exemptions
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects

ROOT = Path(__file__).resolve().parent.parent


def new(name: str = "e", refs: Any = None, **spec: Any) -> dict[str, Any]:
    refs = refs or [{"kind": "ValidatingPolicy", "name": "p"}]
    return {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "PolicyException",
        "metadata": {"name": name, "namespace": "ops"},
        "spec": {"policyRefs": refs, **spec},
    }


def old(match: Any, rules: Any = ("r",), **spec: Any) -> dict[str, Any]:
    return {
        "apiVersion": "kyverno.io/v2",
        "kind": "PolicyException",
        "metadata": {"name": "e", "namespace": "ops"},
        "spec": {"exceptions": [{"policyName": "p", "ruleNames": list(rules)}], "match": match, **spec},
    }


def pods(**resources: Any) -> dict[str, Any]:
    return {"resources": {"kinds": ["Pod"], **resources}}


def config(name: str = "config", **entry: Any) -> dict[str, Any]:
    return {
        "apiVersion": "config.gatekeeper.sh/v1alpha1",
        "kind": "Config",
        "metadata": {"name": name, "namespace": "gatekeeper-system"},
        "spec": {"match": [entry]},
    }


def report(*objects: dict[str, Any], accept: tuple[str, ...] = ()) -> dict[str, Any]:
    return exemptions.report([("x.yaml", documents_from_objects(list(objects)))], accept)


def one(o: dict[str, Any]) -> dict[str, Any]:
    rows = report(o)["exemptions"]
    assert len(rows) == 1
    return dict(rows[0])


def cel(*expressions: str) -> dict[str, Any]:
    return new(matchConditions=[{"name": "c", "expression": e} for e in expressions])


@pytest.mark.parametrize(
    "o",
    [
        new(),
        new(matchConditions=[]),
        cel("true"),
        cel("object.kind == 'Pod'"),
        cel("request.operation in ['CREATE', 'UPDATE']"),
        cel("object.metadata.name.startsWith('')"),
        cel("object.metadata.namespace == 'shop'"),
        old({"any": [pods(names=["*-*-*"])]}),
        old({"any": [pods(names=["*-?????"])]}),
        old({"any": [pods(names=["??????????*"])]}),
        old({"any": [pods(names=[f"{c}*" for c in "abcdefghijklmnopqrstuvwxyz0123456789"])]}),
        old({"any": [pods(selector={"matchLabels": {}})]}),
        old({"any": [pods(selector={"matchExpressions": []})]}),
        old({"any": [pods(namespaces=["openshift-anything"])]}),
        cel("object.metadata.namespace.startsWith('kube-')"),
        config(excludedNamespaces=["kube-*"], processes=["*"]),
        config(excludedNamespaces=["kube-evil"], processes=["*"]),
        old({"any": [pods()]}),
        old({"any": [pods(names=["*"])]}),
        old({"any": [pods(names=["?*"], namespaces=["shop"])]}),
        old({"any": [pods(names=["*-*"], namespaces=["shop"])]}),
        old({"any": [pods(names=["web"]), pods(namespaces=["shop"])]}),
        old({"any": [{**pods(), "subjects": [{"kind": "Group", "name": "system:authenticated"}]}]}),
        old({"any": [pods(namespaces=["kube-system", "shop"])]}),
        config(excludedNamespaces=["*"], processes=["webhook"]),
        config(excludedNamespaces=["shop"], processes=["*"]),
        config(excludedNamespaces=["dev-*"], processes=["audit"]),
    ],
)
def test_what_names_no_workload_is_too_wide(o: dict[str, Any]) -> None:
    r = report(o)
    assert (r["verdict"], exemptions.exit_code(r)) == ("too-wide", 1)
    assert r["exemptions"][0]["fix"]


@pytest.mark.parametrize(
    "o",
    [
        cel("object.metadata.name == 'web'"),
        cel("(object.metadata.name.startsWith('web-')) && object.metadata.namespace == 'shop'"),
        cel("object.metadata.name in ['a', \"b\"]", "size(object.spec.containers) == 1"),
        new(images=["ghcr.io/shop/*"]),
        old({"any": [pods(names=["kube-*"], namespaces=["shop"])]}),
        old({"all": [pods(names=["web"]), pods(namespaces=["shop"])]}),
        old({"any": [pods(names=["web"])]}, conditions={"any": [{"key": "a"}]}),
        old({"any": [pods(selector={"matchLabels": {"a": "b"}})]}),
        old({"any": [{**pods(), "subjects": [{"kind": "ServiceAccount", "name": "ci"}]}]}),
        old({"any": [pods(namespaces=["kube-system"])]}),
        config(excludedNamespaces=["kube-system", "gatekeeper-system"], processes=["*"]),
        old({"any": [pods(names=["db*"])]}),
        old({"any": [pods(selector={"matchExpressions": [{"key": "a", "operator": "In", "values": ["b"]}]})]}),
        old({"any": [{**pods(), "subjects": [{"kind": "User", "name": "ann"}]}]}),
        new(images=["nginx:1.27"]),
        new(images=["registry.example.com:5000/shop/web@sha256:0"]),
    ],
)
def test_what_names_one_or_is_the_platform_is_not(o: dict[str, Any]) -> None:
    r = report(o)
    assert (r["verdict"], exemptions.exit_code(r)) == ("ok", 0), r["exemptions"]


@pytest.mark.parametrize(
    "o",
    [
        cel("object.metadata.name == 'web' || object.metadata.namespace == 'shop'"),
        cel("object.metadata.name == 'a' ? true : true"),
        cel("(object.metadata.name == 'web' || true)"),
        cel("object.metadata.name == 'web' && true ? true : true"),
        new(images=["nginx*"]),
        new(images=["docker.io/library/*"]),
        new(images=["*io/li*"]),
        new(images=["ghcr.io/*"]),
        new(images=["ghcr.io/shop*"]),
        new(images=["gh*r.io/shop/web"]),
        old({"any": [pods(selector={"matchExpressions": [{"key": "a", "operator": "In"}]})]}),
        new(images=["ghcr.io/shop/*", "*"]),
        old({"any": [pods(selector={"matchExpressions": [{"key": "a", "operator": "Exists"}]})]}),
        old({"any": [pods(selector={"matchExpressions": [{"key": "a", "operator": ["In"]}]})]}),
        old({"any": [pods(selector={"matchExpressions": [{"operator": "In", "values": ["b"]}]})]}),
        old({"any": [pods(selector={"matchLabels": {"app": "*"}})]}),
        old({"any": [{**pods(), "subjects": [{"kind": "ServiceAccount", "namespace": "*", "name": "default"}]}]}),
        old({"any": [{**pods(), "subjects": [{"kind": ["Group"], "name": "ci"}]}]}),
        cel("object.metadata.namein['ab']"),
        old({"any": [{**pods(), "subjects": [{"kind": "User", "name": "system:kube-scheduler"}]}]}),
        cel("object.metadata.name != 'web'"),
        cel("!(object.metadata.name == 'web')"),
        cel("object.metadata.name == 'web\\'"),
        cel("object.metadata.name == 'web-*'"),
        cel("object.metadata.labels.a == \"object.metadata.name == 'x'\""),
        cel("true // && object.metadata.name == 'web'"),
        cel("object.metadata.name == 'web' && true // ' \n || true //'"),
        cel("object.metadata.name == 'web' && '''a'b''' != 'x' || true || '''c'd''' == ''"),
        cel("object.metadata.name == 'web' && 'a\\' != 'b' || 'c' == 'c'"),
        cel("request.name == ''"),
        cel("object.metadata.name in ['']"),
        new(images=["*"]),
        new(images=[".*"]),
        new(images=["*/*"]),
        new(images=["ghcr.io/shop/a"], allowedValues=["true"]),
        new(allowedValues=["ALL"]),
        old({"any": [pods(names=[""])]}),
        old({"any": [pods(names=[" *"])]}),
        old({"any": [pods(names=["[a-z]*"])]}),
        old({"any": [pods(selector={"matchExpressions": [{"key": "a", "operator": "DoesNotExist"}]})]}),
        old({"any": [pods(selector={"matchLabels": {"*": "*"}})]}),
        old({"any": [pods(selector={"app": "web"})]}),
        old({"any": [pods(annotations={"*": "*"})]}),
        old({"any": [{**pods(), "subjects": [{"kind": "Group", "name": "system:*"}]}]}),
        old({"any": [{**pods(), "subjects": [{"kind": "Group"}]}]}),
        old({"any": [{**pods(), "clusterRoles": ["system:basic-user"]}]}),
        old(
            {
                "any": [
                    {
                        **pods(),
                        "subjects": [
                            {"kind": "ServiceAccount", "namespace": "kube-system", "name": "replicaset-controller"}
                        ],
                    }
                ]
            }
        ),
        old({"any": [pods(names=["web"])]}, rules=[]),
        config(excludedNamespaces=["shop"]),
        config(excludedNamespaces=["shop"], processes=["new-one"]),
        {**new(), "apiVersion": "Policies.Kyverno.io/v1"},
        {**new(), "kind": "policyexception"},
        {**new(), "kind": "{{ .Values.kind }}"},
        {**new(), "kind": "${KIND}"},
        {**new(), "kind": "PolicyExceptions"},
        {**new(), "kind": 5},
        {**config(excludedNamespaces=["*"], processes=["*"]), "kind": "config"},
        {**config(excludedNamespaces=["*"], processes=["*"]), "apiVersion": "Config.Gatekeeper.sh/v1alpha1"},
        {
            "apiVersion": "core/v1",
            "kind": "Namespace",
            "metadata": {"name": "a", "labels": {exemptions.IGNORE_LABEL: ""}},
        },
        {"apiVersion": "constraints.gatekeeper.sh/v1beta1", "metadata": {"name": "own"}, "spec": {}},
        new(validations=[{"expression": "true"}]),
        old({"any": [pods(namespaces=["shop"])]}, conditions={"any": [{"key": "a"}]}),
        old({"any": [pods(namespaceSelector={"matchLabels": {"a": "b"}})]}),
        old({"any": [pods(names=["!web"])]}),
        old({}),
        old({"any": [pods()], "all": [pods()]}),
        old({"any": [pods(names="web")]}),
        old({"any": [pods(names=[1])]}),
        old({"any": "web"}),
        old({"any": [pods(names=["web"])]}, rules=[2]),
        new(refs=[{"name": "p"}]),
        new(matchConditions=[{"name": "c"}]),
        new(matchConditions={"a": "b"}),
        config(excludedNamespaces="shop", processes=["*"]),
        {**new(), "spec": None},
        {**new(), "spec": ["x"]},
        {**new(), "metadata": {}},
    ],
)
def test_what_is_not_read_is_not_a_pass(o: dict[str, Any]) -> None:
    r = report(o)
    assert (r["verdict"], exemptions.exit_code(r)) == ("not-determined", 5), r


def test_one_wide_entry_beside_a_narrow_one_is_the_one_shown() -> None:
    row = one(old({"any": [pods(names=["web"], namespaces=["a"]), pods(namespaces=["shop"])]}))
    assert row["exempts"] == "everything in shop"
    assert one(old({"any": [pods(namespaces=["*"])]}))["exempts"] == "everything in every namespace"
    mixed = one(config(excludedNamespaces=["kube-system", "shop"], processes=["*"]))
    assert mixed["exempts"] == "everything in shop"


def test_a_safeguard_kyverno_ignores_does_not_count() -> None:
    kinds = [{"kind": "ValidatingPolicy", "name": "a"}, {"kind": "ImageValidatingPolicy", "name": "b"}]
    row = one(new(refs=kinds, validations=[{"expression": "false"}]))
    assert row["wide"] is True
    assert "ignored for ImageValidatingPolicy b" in " ".join(row["notes"])


def test_gatekeeper_leaves_the_audit_or_not() -> None:
    assert one(config(excludedNamespaces=["shop"], processes=["webhook"]))["stillAudited"] == "yes"
    both = report(config(excludedNamespaces=["shop"], processes=["webhook", "audit"]))
    assert both["exemptions"][0]["stillAudited"] == "no"
    assert "nothing reports what it lets in" in exemptions.text(both)


def test_only_the_config_named_config_counts() -> None:
    row = one(config(name="other", excludedNamespaces=["*"], processes=["*"]))
    assert row["wide"] is False and "named config" in row["exempts"]


def test_processes_that_check_nothing_are_no_exemption() -> None:
    assert report(config(excludedNamespaces=["*"], processes=["sync", "mutation-webhook"]))["exemptions"] == []


def test_the_ignore_label_and_a_constraint() -> None:
    def space(name: str, labels: Any) -> dict[str, Any]:
        return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}

    label = exemptions.IGNORE_LABEL
    assert one(space("shop", {label: ""}))["wide"] is True
    assert "no reason" in " ".join(one(space("shop", {label: ""}))["notes"])
    assert one(space("kube-system", {label: "x"}))["wide"] is False
    assert report(space("shop", {"a": "b"}))["exemptions"] == []

    def constraint(*spaces: str) -> dict[str, Any]:
        return {
            "apiVersion": "constraints.gatekeeper.sh/v1beta1",
            "kind": "K8sRequiredLabels",
            "metadata": {"name": "own"},
            "spec": {"match": {"excludedNamespaces": list(spaces)}},
        }

    assert one(constraint("shop"))["wide"] is False
    assert one(constraint("*"))["wide"] is True


def test_accept_shows_it_and_does_not_count_it() -> None:
    full = "PolicyException.policies.kyverno.io ops/e"
    r = report(new(), accept=(full,))
    assert r["verdict"] == "ok" and r["exemptions"][0]["accepted"]
    assert f"kept {full}" in exemptions.text(r)
    # The other API's exception of the same name, and a part of a name, are something else.
    assert report(new(), old({"any": [pods()]}), accept=(full,))["verdict"] == "too-wide"
    assert report(cel("object.metadata.name == 'a'"), accept=("ops/e",))["verdict"] == "not-determined"


def test_accepting_one_entry_of_a_config_accepts_no_other_and_not_what_it_grows_into() -> None:
    name = "Config.config.gatekeeper.sh gatekeeper-system/config shop (*)"
    assert report(config(excludedNamespaces=["shop"], processes=["*"]), accept=(name,))["verdict"] == "ok"
    grown = config(excludedNamespaces=["shop", "pay"], processes=["*"])
    assert report(grown, accept=(name,))["verdict"] == "too-wide"
    audit = config(excludedNamespaces=["shop"], processes=["audit"])
    assert report(audit, accept=(name,))["verdict"] == "too-wide"


def test_a_name_two_exemptions_share_accepts_neither() -> None:
    r = report(new(), new(), accept=("PolicyException.policies.kyverno.io ops/e",))
    assert r["verdict"] == "too-wide" and "does not say which" in r["notDetermined"][0]
    hidden = report(new(name="e\u200b"), accept=("PolicyException.policies.kyverno.io ops/e",))
    assert hidden["verdict"] == "too-wide"


def test_a_pattern_too_loose_to_name_anything_is_shown_as_it_is() -> None:
    assert one(old({"any": [pods(names=["a*"], namespaces=["shop"])]}))["exempts"] == "every a* in shop"


def test_a_kustomize_patch_beside_an_exemption_hides_nothing() -> None:
    fine = cel("object.metadata.name == 'web'")
    assert report(fine, [{"op": "replace", "path": "/a"}])["verdict"] == "ok"  # type: ignore[arg-type]
    assert report(fine, [new()])["verdict"] == "not-determined"  # type: ignore[arg-type]


def test_the_user_says_which_other_namespaces_are_the_platform() -> None:
    def verdict(space: str, *platform: str) -> str:
        docs = documents_from_objects([config(excludedNamespaces=[space], processes=["*"])])
        return str(exemptions.report([("x", docs)], (), platform)["verdict"])

    assert verdict("cert-manager") == verdict("openshift-*") == "too-wide"
    assert verdict("cert-manager", "cert-manager") == verdict("openshift-*", "openshift-*") == "ok"
    assert verdict("openshift-dns", "openshift-*") == "ok"
    assert verdict("openshift-*", "openshift-dns") == verdict("*", "openshift-*") == "too-wide"


def test_covers_is_true_false_or_not_settled() -> None:
    def covers(o: dict[str, Any], name: str = "web-1", namespace: str = "shop") -> bool | None:
        found, missing, _ = exemptions.read([("x", documents_from_objects([o]))])
        assert not missing
        return exemptions.covers(found[0], name, namespace)

    label = {"selector": {"matchLabels": {"a": "b"}}}
    assert covers(old({"any": [pods(**label), pods(names=["web-*"])]})) is True
    assert covers(old({"any": [pods(**label), pods(names=["db"])]})) is None
    assert covers(old({"all": [pods(**label), pods(names=["db"])]})) is False
    assert covers(old({"any": [{"resources": {"kinds": ["Deployment"], "names": ["web-1"]}}]})) is None
    assert covers(cel("object.kind == 'Deployment'")) is None
    assert covers(new(images=["*"])) is None
    assert covers(cel("object.metadata.name == '[a-z][a-z]'"), "ab") is False
    assert covers(cel("request.operation == 'Pod'")) is None
    assert covers(config(name="other", excludedNamespaces=["*"], processes=["*"])) is False


def test_what_a_config_entry_leaves_out_of_what() -> None:
    def said(*processes: str) -> tuple[str, str]:
        row = one(config(excludedNamespaces=["shop"], processes=list(processes)))
        return row["from"], row["stillAudited"]

    assert said("*") == ("every constraint, at admission", "no")
    assert said("audit") == ("every constraint, in the audit only", "no")
    pattern = one(config(excludedNamespaces=["dev-*"], processes=["*"]))
    assert "do not exist yet" in " ".join(pattern["notes"])


def test_who_may_grant_one() -> None:
    def kyverno(*args: str) -> dict[str, Any]:
        spec = {"template": {"spec": {"containers": [{"name": "k", "args": list(args)}]}}}
        return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "k"}, "spec": spec}

    every = report(kyverno("--enablePolicyException=true", "--exceptionNamespace=*"))["whoMayGrant"]
    assert "every namespace" in every[0]
    assert report(kyverno("--enablePolicyException=true", "--exceptionNamespace", "*"))["whoMayGrant"] == every
    assert report(kyverno("--enablePolicyException", "--exceptionNamespace=*"))["whoMayGrant"] == every
    assert report(kyverno("--enablePolicyException=True", "--exceptionNamespace=*"))["whoMayGrant"] == every
    assert report(kyverno("--enablePolicyException", "false"))["whoMayGrant"] == []
    assert report(kyverno("--enablePolicyException=true", "--exceptionNamespace=ops"))["whoMayGrant"] == []
    assert report(kyverno())["whoMayGrant"] == []
    assert "no effect" in report(kyverno("--enablePolicyException=false"))["whoMayGrant"][0]


def test_another_products_kind_of_the_same_name_is_not_read() -> None:
    kubeconfig = {"apiVersion": "v1", "kind": "Config", "metadata": {"name": "config"}, "spec": {"match": "x"}}
    assert report(kubeconfig) == {**report(kubeconfig), "verdict": "ok", "exemptions": []}


def test_a_key_written_twice_is_not_determined(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "e.yaml"
    f.write_text(
        "apiVersion: policies.kyverno.io/v1\nkind: PolicyException\nmetadata: {name: e}\nspec:\n"
        "  policyRefs: [{kind: ValidatingPolicy, name: p}]\n  matchConditions: []\n"
        "  matchConditions: [{name: c, expression: \"object.metadata.name == 'x'\"}]\n"
    )
    assert main(["policy", "exemptions", "-f", str(f)]) == 5
    assert "written twice" in capsys.readouterr().out


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "e.yaml"
    f.write_text(json.dumps(new(name="e\u202egnp")))
    assert main(["policy", "exemptions", "-f", str(f)]) == 1
    out = capsys.readouterr().out
    assert "WIDE PolicyException" in out and "\u202e" not in out
    assert main(["--format", "json", "policy", "exemptions", "-f", str(f)]) == 1
    out = capsys.readouterr().out
    assert json.loads(out)["verdict"] == "too-wide" and "\u202e" not in json.loads(out)["exemptions"][0]["object"]


@pytest.mark.parametrize("name", ["*", "a*", "[a-z]*", ""])
def test_a_platform_namespace_must_name_one(tmp_path: Path, name: str) -> None:
    f = tmp_path / "e.yaml"
    f.write_text(json.dumps(new()))
    assert main(["policy", "exemptions", "-f", str(f), "--platform-namespace", name]) == 2


@pytest.mark.parametrize("text", ["", "# nothing\n", "a: 1\n", "- apiVersion: v1\n"])
def test_a_file_that_holds_no_object_is_refused(tmp_path: Path, text: str) -> None:
    f = tmp_path / "e.yaml"
    f.write_text(text)
    assert main(["policy", "exemptions", "-f", str(f)]) in {2, 4, 5}


def test_the_real_cluster_cases_are_all_settled_and_cover_both_answers() -> None:
    spec = importlib.util.spec_from_file_location("ekt", ROOT / "scripts" / "exemption_kind_test.py")
    assert spec and spec.loader
    ekt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ekt)
    seen = set()
    for title, _, exception in ekt.CASES:
        wanted, broad = ekt.predict(exception)
        assert None not in wanted.values() and True in wanted.values(), title
        # Wide exactly when, in some namespace, both the named and the unnamed Pod get in.
        assert broad is any(all(wanted[n, ns] for n in ekt.NAMES) for ns in ekt.SPACES), title
        seen.add(broad)
    assert seen == {True, False}
