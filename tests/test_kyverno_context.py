"""What a Kyverno rule reads beside the fields of a request: its context, functions, images, and patterns with
variables, wildcards or null in them (G659).

Each row of ``CASES`` was asked of Kyverno 1.19.2's own command line (``kyverno apply`` for a CREATE, ``kyverno test``
for the rest) and is what it said. The rows are small on purpose: made-up rules by the hundred are in
``tests/data/kyverno_cli_conditions.json``, and these say what each part of the compiler is for.
"""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_image_parts as parts

Obj = dict[str, Any]
PROBE = {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]}


def _policy(rule: Obj, **spec: Any) -> Obj:
    return {
        "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
        "spec": {"validationFailureAction": "Enforce", "background": False, "rules": [rule], **spec},
    }  # fmt: skip


def _probe(**fields: Any) -> Obj:
    about = {"name": "o", "namespace": "default", **fields.pop("metadata", {})}
    return {"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": about, **fields}


def _var(name: str, **entry: Any) -> Obj:
    return {"name": name, "variable": entry}


def _deny(key: Any, operator: str, value: Any, **more: Any) -> Obj:
    conditions = {"all": [{"key": key, "operator": operator, "value": value}]}
    return {"validate": {"message": "no", "deny": {"conditions": conditions}}, **more}


def _pattern(pattern: Obj, **more: Any) -> Obj:
    return {"validate": {"message": "no", "pattern": pattern}, **more}


def _each(*loops: Obj, **more: Any) -> Obj:
    return {"validate": {"message": "no", "foreach": list(loops)}, **more}


LIST = '["dev","prod"]'
CASES: dict[str, tuple[Obj, Obj, str, str]] = {
    # -- a context --
    "an entry with a path": (
        _deny("{{ v }}", "Equals", "x", context=[_var("v", jmesPath="request.object.a")]),
        {"a": "x"},
        "CREATE",
        "fail",
    ),
    "an entry whose field is not there is an error": (
        _deny("{{ v }}", "Equals", "x", context=[_var("v", jmesPath="request.object.a")]),
        {},
        "CREATE",
        "error",
    ),
    "and still one behind ||": (
        _deny("{{ v || 'x' }}", "Equals", "x", context=[_var("v", jmesPath="request.object.a")]),
        {},
        "CREATE",
        "error",
    ),
    "an entry that is null is an error too": (
        _deny("{{ v }}", "Equals", "x", context=[_var("v", jmesPath="request.object.a")]),
        {"a": None},
        "CREATE",
        "error",
    ),
    "a default takes its place": (
        _deny("{{ v }}", "Equals", "x", context=[_var("v", jmesPath="request.object.a", default="x")]),
        {},
        "CREATE",
        "fail",
    ),
    "and the place of an error in the path": (
        _deny("{{ v }}", "Equals", "x", context=[_var("v", jmesPath="length(request.object.a)", default="x")]),
        {"a": 5},
        "CREATE",
        "fail",
    ),
    "an entry nobody asks for is never worked out": (
        _deny("{{ request.object.a }}", "Equals", "x", context=[_var("v", jmesPath="request.object.nope")]),
        {"a": "y"},
        "CREATE",
        "pass",
    ),
    "an entry reads those before it": (
        _deny("{{ w }}", "Equals", 2, context=[_var("v", value=["a", "b"]), _var("w", jmesPath="length(v)")]),
        {},
        "CREATE",
        "fail",
    ),
    "a path into a value": (
        _deny("{{ v }}", "Equals", "b", context=[_var("v", value={"k": ["a", "b"]}, jmesPath="k[1]")]),
        {},
        "CREATE",
        "fail",
    ),
    "a value that is null at the path has no default": (
        _deny("{{ v }}", "Equals", "x", context=[_var("v", value={"k": None}, jmesPath="k", default="x")]),
        {},
        "CREATE",
        "error",
    ),
    "a list of an entry holds floats": (
        _deny("{{ request.object.a }}", "Equals", "{{ v }}", context=[_var("v", value=[80])]),
        {"a": [80]},
        "CREATE",
        "fail",
    ),
    "an entry of a foreach": (
        _each(
            {
                "list": "request.object.a",
                "context": [_var("v", jmesPath="element.k", default="none")],
                "deny": {"conditions": {"any": [{"key": "{{ v }}", "operator": "Equals", "value": "none"}]}},
            }
        ),
        {"a": [{"k": "x"}, {}]},
        "CREATE",
        "fail",
    ),
    # On an update the old object is held to the rule as well. What the first reading loaded is not loaded again.
    "an update keeps the entries of the new object": (
        _deny("{{ v }}", "NotEquals", "ok", context=[_var("v", jmesPath="request.oldObject.a && request.object.a")]),
        {"a": "x"},
        "UPDATE",
        "skip",
    ),
    # -- a set written as JSON, which is what a ConfigMap holds --
    "a list written as text, met": (
        _deny("{{ request.object.a }}", "AnyNotIn", "{{ request.object.b }}"),
        {"a": "prod", "b": LIST},
        "CREATE",
        "pass",
    ),
    "a list written as text, not met": (
        _deny("{{ request.object.a }}", "AnyNotIn", "{{ request.object.b }}"),
        {"a": "test", "b": LIST},
        "CREATE",
        "fail",
    ),
    "a list against a list written as text": (
        _deny("{{ request.object.a }}", "AnyNotIn", "{{ request.object.b }}"),
        {"a": ["prod", "test"], "b": LIST},
        "CREATE",
        "fail",
    ),
    # -- functions --
    "to_upper": (_deny("{{ to_upper(request.object.a) }}", "Equals", "AB"), {"a": "aB"}, "CREATE", "fail"),
    "split": (_deny("{{ split(request.object.a, '/')[0] }}", "Equals", "x"), {"a": "x/y"}, "CREATE", "fail"),
    "to_number of a word is null": (
        _deny("{{ to_number(request.object.a) }}", "NotEquals", 1),
        {"a": "x"},
        "CREATE",
        "pass",
    ),
    "the values of a map": (
        _deny("{{ request.object.a.*.k }}", "AnyIn", "x"),
        {"a": {"p": {"k": "x"}, "q": {}}},
        "CREATE",
        "fail",
    ),
    "a field named by another": (
        _deny("{{ request.object.a.\"{{ request.object.b }}\" || 'none' }}", "Equals", "x"),
        {"a": {"p-1": "x"}, "b": "p-1"},
        "CREATE",
        "fail",
    ),
    "a text with a variable in it": (
        _deny("{{ request.object.a }}", "Equals", "x-{{ request.object.b }}"),
        {"a": "x-1", "b": 1},
        "CREATE",
        "fail",
    ),
    "an error inside another variable counts though nothing reads it": (
        _deny("{{ request.object.a[?k == '{{ request.object.nope }}'] }}", "Equals", "x"),
        {"a": "y"},
        "CREATE",
        "error",
    ),
    "a list from the object is read as it is": (
        _deny("{{ request.object.a }}", "AnyIn", ["x"]),
        {"a": ["x", "y"]},
        "CREATE",
        "fail",
    ),
    "an empty name is a field and not an empty text": (
        _deny('{{ request.object.a || "" }}', "Equals", ""),
        {},
        "CREATE",
        "pass",
    ),
    # -- a pattern with variables --
    "a pattern takes a value of the object": (
        _pattern({"a": "{{ request.object.b }}"}),
        {"a": "x", "b": "x"},
        "CREATE",
        "pass",
    ),
    "and is held to it": (_pattern({"a": "{{ request.object.b }}"}), {"a": "y", "b": "x"}, "CREATE", "fail"),
    "as an amount": (_pattern({"a": "{{ request.object.b }}"}), {"a": "1Gi", "b": "1024Mi"}, "CREATE", "pass"),
    "a variable without a value is an error": (
        _pattern({"a": "{{ request.object.b }}"}),
        {"a": "x"},
        "CREATE",
        "error",
    ),
    "and is looked up for a deletion": (_pattern({"a": "{{ request.object.b }}"}), {"a": "x"}, "DELETE", "error"),
    # -- labels and annotations with a wildcard in the key --
    "a wildcard key finds the key": (
        _pattern({"metadata": {"labels": {"app/*": "x"}}}),
        {"metadata": {"labels": {"app/a": "x", "b": "y"}}},
        "CREATE",
        "pass",
    ),
    "whose value is held to the pattern": (
        _pattern({"metadata": {"labels": {"app/*": "x"}}}),
        {"metadata": {"labels": {"app/a": "y"}}},
        "CREATE",
        "fail",
    ),
    "no key that fits": (
        _pattern({"metadata": {"labels": {"app/*": "x"}}}),
        {"metadata": {"labels": {"b": "x"}}},
        "CREATE",
        "fail",
    ),
    "one that must not be there": (
        _pattern({"metadata": {"labels": {"X(app/*)": "null"}}}),
        {"metadata": {"labels": {"app/a": "x"}}},
        "CREATE",
        "fail",
    ),
    # -- a foreach inside another --
    "a pattern is held to the element around one that is no map": (
        _each({"list": "request.object.a", "foreach": [{"list": "element.k", "pattern": {"=(k)": "5"}}]}),
        {"a": [{"k": "1"}], "k": "5"},
        "CREATE",
        "fail",
    ),
}


@pytest.mark.parametrize("name", CASES)
def test_kyverno_says(name: str) -> None:
    rule, fields, operation, wanted = CASES[name]
    c = kc.compile_policy(_policy({"name": "r", "match": PROBE, **rule}), cli=True)[0]
    assert c.objects, c.refused
    assert kc.status(c, kc.test_request(_probe(**fields), operation, None))[0] == wanted


def test_the_cases_have_every_answer() -> None:
    assert {wanted for *_, wanted in CASES.values()} == {"pass", "fail", "error", "skip"}


# -- what only a cluster has -------------------------------------------------------------------------------------------


def _made(rule: Obj, **spec: Any) -> kc.Compiled:
    return kc.compile_policy(_policy({"name": "r", "match": PROBE, **rule}, **spec))[0]


def test_a_configmap_is_the_parameter_of_the_policy_and_nothing_passes_while_there_is_none() -> None:
    entry = {"name": "allowed", "configMap": {"name": "teams", "namespace": "platform"}}
    c = _made(_deny("{{ request.object.a }}", "AnyNotIn", "{{ allowed.data.names }}", context=[entry]))
    policy, binding = c.objects[0]["spec"], c.objects[1]["spec"]
    assert policy["paramKind"] == {"apiVersion": "v1", "kind": "ConfigMap"}
    assert binding["paramRef"] == {"name": "teams", "namespace": "platform", "parameterNotFoundAction": "Deny"}
    assert any("platform/teams" in n and "refuses every request" in n for n in c.notes)
    teams = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "teams", "namespace": "platform"}}
    held = {**teams, "data": {"names": LIST}}
    assert kc.status(c, vap.Request(_probe(a="prod")), [held])[0] == "pass"
    assert kc.status(c, vap.Request(_probe(a="test")), [held])[0] == "fail"
    assert kc.status(c, vap.Request(_probe(a="prod")), [teams])[0] == "error"  # no such key


def test_a_configmap_from_a_file_is_written_into_the_policy() -> None:
    entry = {"name": "allowed", "configMap": {"name": "teams", "namespace": "platform"}}
    rule = {
        "name": "r",
        "match": PROBE,
        **_deny("{{ request.object.a }}", "AnyNotIn", "{{ allowed.data.names }}", context=[entry]),
    }
    teams = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "teams"}, "data": {"names": LIST}}
    c = kc.compile_policy(_policy(rule), config_maps={("platform", "teams"): teams})[0]
    assert "paramKind" not in c.objects[0]["spec"] and "paramRef" not in c.objects[1]["spec"]
    assert [kc.status(c, vap.Request(_probe(a=a)))[0] for a in ("prod", "test")] == ["pass", "fail"]
    assert any("compile again when it changes" in n for n in c.notes)
    other = kc.compile_policy(_policy(rule), config_maps={("default", "teams"): teams})[0]  # one of another namespace
    assert "paramKind" in other.objects[0]["spec"]


def test_a_policy_with_a_parameter_brings_the_one_that_keeps_the_api_server_watching() -> None:
    """Kubernetes stops watching ConfigMaps for policies when the last one that has one goes, and cannot begin again:
    seen on 1.35, where a policy made again was held to the old ConfigMap for as long as the server ran."""
    entry = {"name": "allowed", "configMap": {"name": "teams"}}
    rule = {"name": "r", "match": PROBE, **_deny("{{ allowed.data.a }}", "Equals", "x", context=[entry])}
    policy, binding = kc.report([_policy(rule)])["objects"][-2:]
    assert policy["metadata"]["name"] == binding["spec"]["policyName"] == "kube-noob-keeps-configmap-parameters"
    assert policy["spec"]["paramKind"] == {"apiVersion": "v1", "kind": "ConfigMap"} and "paramRef" in binding["spec"]
    asked = vap.decide(policy, [binding], vap.Request(_probe()))
    assert asked.outcome == "not-matched"
    without = kc.report([_policy({"name": "r", "match": PROBE, **_pattern({"a": "x"})})])["objects"]
    assert len(without) == 2
    crd = {"spec": {"paramKind": {"apiVersion": "x.test/v1", "kind": "Limit"}}}
    assert kc.keepers([crd]) == []  # one of a CustomResourceDefinition is watched in another way


@pytest.mark.parametrize("sent", ["{{ request.object.metadata.name }}", "{{ nothing }}", "x \\{{ a }}"])
def test_a_variable_the_object_carries_itself_is_not_followed(sent: str) -> None:
    """Kyverno looks for variables in a list or a map it has just put in place of one, and so into what the sender of
    the object wrote there: it finds another value than the one that is stored, or an error."""
    c = _made(_deny("{{ request.object.a }}", "AnyIn", ["o"]))
    for a in ([sent], {"k": sent}, [{"k": [sent]}]):
        word, why = kc.status(c, vap.Request(_probe(a=a)))
        assert word == "fail" and "cannot tell" in why
    assert kc.status(c, vap.Request(_probe(a=sent)))[0] == "pass"  # a text alone is not looked into
    assert kc.status(c, vap.Request(_probe(a=["{ a }"])))[0] == "pass"


def test_the_namespace_of_a_configmap_can_be_that_of_the_request() -> None:
    entry = {"name": "own", "configMap": {"name": "teams", "namespace": "{{ request.namespace }}"}}
    c = _made(_deny("{{ own.data.x }}", "Equals", "a", context=[entry]))
    assert c.objects[1]["spec"]["paramRef"] == {"name": "teams", "parameterNotFoundAction": "Deny"}


def test_the_namespace_of_a_request_is_read_without_a_call() -> None:
    entry = {"name": "level", "apiCall": {"urlPath": "/api/v1/namespaces/{{request.namespace}}",
                                          "jmesPath": "metadata.labels.level || 'open'"}}  # fmt: skip
    c = _made(_deny("{{ level }}", "Equals", "closed", context=[entry]))
    assert "namespaceObject" in str(c.objects[0]["spec"]["variables"])

    def says(labels: Obj) -> str:
        space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "labels": labels}}
        return kc.status(c, vap.Request(_probe(), namespace=space))[0]

    assert (says({"level": "closed"}), says({}), says({"level": "x"})) == ("fail", "pass", "pass")


@pytest.mark.parametrize(
    ("entry", "why"),
    [
        ({"apiCall": {"urlPath": "/api/v1/pods", "jmesPath": "items[0]"}}, "a call of the API server"),
        ({"apiCall": {"service": {"url": "https://x.test/"}, "jmesPath": "a"}}, "a call of the API server"),
        ({"imageRegistry": {"reference": "nginx"}}, "an image registry"),
        ({"globalReference": {"name": "g"}}, "global context"),
        ({"configMap": {"name": "{{ request.object.a }}"}}, "worked out while the rule runs"),
    ],
)
def test_what_a_policy_of_kubernetes_cannot_look_up_is_refused_by_name(entry: Obj, why: str) -> None:
    asks = "{{ v.data.x }}" if "configMap" in entry else "{{ v }}"  # Kyverno takes no other question about one
    c = _made(_deny(asks, "Equals", "x", context=[{"name": "v", **entry}]))
    assert not c.objects and why in c.refused, c.refused
    # Kyverno loads an entry only where something asks for it, and so an entry nobody reads refuses nothing.
    unread = _made(_deny("{{ request.object.a }}", "Equals", "x", context=[{"name": "v", **entry}]))
    assert unread.objects, unread.refused


@pytest.mark.parametrize(
    ("context", "why"),
    [
        ([_var("v", value="a", default="b")], "without a jmesPath"),
        ([_var("v", jmesPath="a..b")], "Kyverno does not take"),
        ([_var("v", value="{{ `5` }}")], "does not take the policy"),
        ([_var("request", value="a")], "of the name"),
    ],
)
def test_a_context_kyverno_does_not_take_is_refused_though_nothing_reads_it(context: list[Obj], why: str) -> None:
    for rule in (_deny("{{ request.object.a }}", "Equals", "x"), _pattern({"a": "x"})):
        c = _made({**rule, "context": context})
        assert not c.objects and why in c.refused, c.refused


def test_an_entry_that_is_only_named_by_chance_and_can_fail_is_not_guessed_at() -> None:
    # Kyverno looks for the name in the text of the expression, and loads the entry for a word in quotes as well.
    c = _made(_deny("{{ request.object.a == 'v' }}", "Equals", True, context=[_var("v", jmesPath="request.object.b")]))
    assert not c.objects and "by chance" in c.refused
    sure = _made(_deny("{{ request.object.a == 'v' }}", "Equals", True, context=[_var("v", value="b")]))
    assert sure.objects


def test_an_update_is_refused_where_it_cannot_be_told_which_value_an_entry_has() -> None:
    conditions = {"any": [{"key": "{{ request.object.a }}", "operator": "Equals", "value": "bad"},
                          {"key": "{{ v }}", "operator": "Equals", "value": "bad"}]}  # fmt: skip
    rule = {"context": [_var("v", jmesPath="request.object.b", default="none")],
            "validate": {"message": "no", "deny": {"conditions": conditions}}}  # fmt: skip
    c = _made(rule)

    def updated(new: Obj, old: Obj) -> tuple[str, str]:
        return kc.status(c, vap.Request(new, old=old, operation="UPDATE"))

    assert updated(_probe(a="bad", b="x"), _probe(a="bad", b="x"))[0] == "skip"  # it was wrong already
    # `v` was not asked for when the new object failed by its `a`; the old one failed by its `b`.
    word, why = updated(_probe(a="bad", b="x"), _probe(a="ok", b="bad"))
    assert word == "fail" and "cannot tell" in why
    assert any("of its context has changed" in n for n in c.notes)


# -- a null, and a key that several labels fit -------------------------------------------------------------------------


def test_a_null_in_a_pattern_is_read_both_as_kubectl_create_and_as_kubectl_apply_send_it() -> None:
    # A real API server stores {"c": null} when the policy comes by `kubectl create` and {} when it comes by
    # `kubectl apply`: what Kyverno runs is not in the file, and so an object has to pass either way.
    c = _made(_pattern({"a": {"b": None, "c": "x"}}))
    assert any("kubectl apply" in n and "null" in n for n in c.notes)
    says = [kc.status(c, vap.Request(_probe(a=a)))[0] for a in ({"c": "x"}, {"b": "1", "c": "x"}, {"c": "y"})]
    assert says == ["pass", "fail", "fail"]
    in_a_list = _made(_pattern({"k": [None]}))
    assert in_a_list.objects and not in_a_list.notes[1:]  # both send it


def test_an_update_is_let_through_for_a_null_only_where_the_old_object_failed_both_ways() -> None:
    """A run against Kyverno's webhook found it. The rule as ``kubectl apply`` sends it has no ``d``, so the old object
    did not fail and the update is refused; as written the old object fails for its ``d``."""
    c = _made(_pattern({"d": None, "=(c)": {"b": "1"}}))
    good, bad = _probe(d=["x"]), _probe(c="x", d="10")
    asked = vap.Request(bad, old=good, operation="UPDATE")
    assert vap.decide(c.objects[0], c.objects[1:2], asked).outcome == "denied"
    again = vap.Request(bad, old=_probe(c="y"), operation="UPDATE")  # fails for its c, whichever way it is read
    assert vap.decide(c.objects[0], c.objects[1:2], again).outcome == "allowed"


def test_every_label_a_wildcard_key_fits_is_held_to_the_pattern() -> None:
    """Kyverno takes the first it comes upon in a map of Go, whose order is chance: the same object passes one time and
    fails another."""
    c = _made(_pattern({"metadata": {"labels": {"app/*": "x"}}}))

    def says(**labels: str) -> tuple[str, str]:
        named = {f"app/{k}": v for k, v in labels.items()}
        return kc.status(c, vap.Request(_probe(metadata={"labels": named})))

    assert says(a="x", b="x")[0] == "pass" and says(a="y", b="z")[0] == "fail"
    word, why = says(a="x", b="y")
    assert word == "fail" and "cannot tell" in why
    assert any("picked by chance" in n for n in c.notes)


# -- a part of a resource ----------------------------------------------------------------------------------------------

POD = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web", "namespace": "default"}}
SPACE = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}


def _on(*kinds: str) -> Obj:
    return {"any": [{"resources": {"kinds": list(kinds)}}]}


def test_a_rule_for_exec_sees_the_exec_and_not_the_pod() -> None:
    rule = _deny("{{ request.object.command[0] }}", "Equals", "sh", match=_on("Pod/exec"))
    c = kc.compile_policy(_policy({"name": "r", **rule}))
    assert [x.rule for x in c] == ["r"]  # and none for the controllers of pods
    rules = c[0].objects[0]["spec"]["matchConstraints"]["resourceRules"]
    assert [r["resources"] for r in rules] == [["pods/exec"]] and "CONNECT" in rules[0]["operations"]
    for command, wanted in (("sh", "fail"), ("ls", "pass")):
        asked = {"apiVersion": "v1", "kind": "PodExecOptions", "command": [command]}
        request = vap.Request(asked, operation="CONNECT", subresource="exec", parent=POD, namespace=SPACE)
        assert kc.status(c[0], request)[0] == wanted
    assert kc.status(c[0], vap.Request(POD, namespace=SPACE))[0] == "not matched"


def test_a_scale_is_matched_by_the_kind_it_is_a_part_of() -> None:
    c = kc.compile_policy(
        _policy({"name": "r", **_pattern({"spec": {"replicas": "<9"}}, match=_on("Deployment/scale"))})
    )
    owner = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "default"}}

    def says(replicas: int, was: int = 1) -> str:
        new, old = (
            {"apiVersion": "autoscaling/v1", "kind": "Scale", "metadata": {"name": "web"}, "spec": {"replicas": n}}
            for n in (replicas, was)
        )
        asked = vap.Request(new, old=old, operation="UPDATE", subresource="scale", parent=owner, namespace=SPACE)
        return kc.status(c[0], asked)[0]

    assert (says(8), says(9), says(20, was=10)) == ("pass", "fail", "skip")


def test_a_kind_beside_one_of_its_parts_still_means_the_whole() -> None:
    c = kc.compile_policy(_policy({"name": "r", **_pattern({"spec": {"a": "x"}}, match=_on("Pod", "Pod/status"))}))[0]
    only = kc.compile_policy(_policy({"name": "r", **_pattern({"spec": {"a": "x"}}, match=_on("Pod", "Pod/exec"))}))[0]
    for part, both, one in (
        ("", "fail", "fail"),
        ("status", "fail", "not matched"),
        ("ephemeralcontainers", "fail", "fail"),
    ):
        request = vap.Request(
            POD, old=POD if part else None, operation="UPDATE" if part else "CREATE", subresource=part, namespace=SPACE
        )
        got = [kc.status(x, request)[0].replace("skip", "fail") for x in (c, only)]
        assert got == [both, one], part


def test_a_part_of_a_kind_kubernetes_does_not_have_needs_its_plural() -> None:
    rule = {"name": "r", **_pattern({"a": "x"}, match=_on("kn.test/v1/Probe/scale"))}
    c = kc.compile_policy(_policy(rule))[0]
    assert not c.objects and "name its plural" in c.refused
    assert kc.compile_policy(_policy(rule), plurals={"Probe": "probes"})[0].objects
    status = {"name": "r", **_pattern({"a": "x"}, match=_on("kn.test/v1/Probe/status"))}
    assert kc.compile_policy(_policy(status))[0].objects  # what is sent there is the whole object, by its own kind


# -- images ------------------------------------------------------------------------------------------------------------

SHA = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("image", "wanted"),
    [
        ("nginx", ("docker.io", "nginx", "nginx", "latest", None, "docker.io/nginx:latest")),
        ("library/nginx:1.2", ("docker.io", "library/nginx", "nginx", "1.2", None, "docker.io/library/nginx:1.2")),
        ("ghcr.io/a/b", ("ghcr.io", "a/b", "b", "latest", None, "ghcr.io/a/b:latest")),
        ("localhost:5000/x/y:z", ("localhost:5000", "x/y", "y", "z", None, "localhost:5000/x/y:z")),
        ("a_b/c", ("docker.io", "a_b/c", "c", "latest", None, "docker.io/a_b/c:latest")),
        (f"foo/bar@{SHA}", ("docker.io", "foo/bar", "bar", None, SHA, f"docker.io/foo/bar@{SHA}")),
        (f"q.io/bar:t@{SHA}", ("q.io", "bar", "bar", "t", SHA, f"q.io/bar@{SHA}")),
    ],
)
def test_an_image_is_taken_apart_as_kyverno_takes_it(image: str, wanted: tuple[str | None, ...]) -> None:
    pod = {**POD, "spec": {"containers": [{"name": "c", "image": image}]}}
    (made,) = cel.evaluate(parts.table(), {"object": pod, "request": {"kind": {"kind": "Pod"}}})
    one = made["containers"]["c"]
    assert tuple(one.get(k) for k in ("registry", "path", "name", "tag", "digest", "reference")) == wanted
    assert one["jsonPointer"] == "/spec/containers/0/image"


@pytest.mark.parametrize("image", ["nginx:", "Upper", "a//b", "-a/b", "nginx:1:2", "é"])
def test_an_image_kyverno_cannot_read_is_refused(image: str) -> None:
    rule = _deny("{{ images.containers.*.registry }}", "AnyNotIn", ["docker.io"], match=_on("Pod"))
    c = kc.compile_policy(_policy({"name": "r", **rule}))[0]
    pod = {**POD, "spec": {"containers": [{"name": "c", "image": image}]}}
    assert kc.status(c, vap.Request(pod, namespace=SPACE))[0] == "fail"


def test_images_are_found_in_a_pod_and_in_the_controllers_of_pods() -> None:
    rule = _deny(
        "{{ images.[initContainers, containers][].*.registry[] }}", "AnyNotIn", ["docker.io"], match=_on("Pod")
    )
    made = {c.rule: c for c in kc.compile_policy(_policy({"name": "r", **rule}))}
    assert set(made) == {"r", "autogen-r", "autogen-cronjob-r"}
    for registry, wanted in (("", "pass"), ("ghcr.io/", "fail")):
        spec = {"initContainers": [{"name": "i", "image": "busybox"}],
                "containers": [{"name": "c", "image": registry + "a/b"}]}  # fmt: skip
        about = {"name": "o", "namespace": "default"}
        deployment = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": about,
            "spec": {"template": {"spec": spec}},
        }
        job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": about,
               "spec": {"jobTemplate": {"spec": {"template": {"spec": spec}}}}}  # fmt: skip
        for name, o in (("r", {**POD, "spec": spec}), ("autogen-r", deployment), ("autogen-cronjob-r", job)):
            assert kc.status(made[name], vap.Request(o, namespace=SPACE))[0] == wanted, (name, registry)


# -- a values file -----------------------------------------------------------------------------------------------------


def test_a_values_file_says_what_a_configmap_holds() -> None:
    entry = {"name": "allowed", "configMap": {"name": "teams", "namespace": "platform"}}
    rule = {
        "name": "r",
        "match": PROBE,
        **_deny("{{ request.object.a }}", "AnyNotIn", "{{ allowed.data.names }}", context=[entry]),
    }
    spec = {"results": [{"policy": "p", "rule": "r", "kind": "Probe", "resources": ["o"], "result": "pass"}]}
    values = {"policies": [{"name": "p", "rules": [{"name": "r", "values": {"allowed.data.names": LIST}}]}]}
    assert kc.run_test(spec, [_policy(rule)], [_probe(a="prod")], values)[0]["outcome"] == "ok"
    assert kc.run_test(spec, [_policy(rule)], [_probe(a="test")], values)[0]["got"] == "fail"
    unsaid = kc.run_test(spec, [_policy(rule)], [_probe(a="prod")])[0]
    assert unsaid["outcome"] == "not determined" and "says nothing" in unsaid["why"]


def test_a_values_file_sets_the_namespace_of_a_request() -> None:
    rule = {"name": "r", "match": PROBE, **_deny("{{ request.namespace }}", "Equals", "prod")}
    spec = {"results": [{"policy": "p", "rule": "r", "kind": "Probe", "resources": ["o"], "result": "fail"}]}
    values = {"policies": [{"name": "p", "rules": [{"name": "r", "values": {"request.namespace": "prod"}}]}]}
    assert kc.run_test(spec, [_policy(rule)], [_probe()], values)[0]["outcome"] == "ok"
