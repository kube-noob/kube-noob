"""kube-noob's CEL, held to what an API server answered (G648).

`tests/data/cel_server_answers.json` is what the API server of Kubernetes 1.35 said of each expression in
`tests/data/cel_corpus.txt`, recorded by `scripts/cel_kind_test.py --record` from a policy bound with `Warn`. Here the
same expressions are read without a server, and the answers must be the same: true, false, or an error. Where kube-noob
cannot say, it must say that and not guess, and how often that happens is held to a number.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cel, vap

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data"


def _script() -> Any:
    spec = importlib.util.spec_from_file_location("cel_kind_test", ROOT / "scripts" / "cel_kind_test.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SCRIPT = _script()
RECORD = json.loads((DATA / "cel_server_answers.json").read_text(encoding="utf-8"))
ANSWERS: list[tuple[str, Any]] = [(e, a) for e, a in RECORD["answers"]]
#: Expressions kube-noob does not answer: other libraries of the API server (addresses, versions, bytes, time zones),
#: who may do what, and three ways of writing that Python has no equal for.
CANNOT_SAY = 27


def test_the_record_is_of_the_corpus_as_it_stands() -> None:
    expressions, _ = SCRIPT.corpus()
    assert [e for e, _ in ANSWERS] == expressions, "run scripts/cel_kind_test.py --record again: the corpus changed"
    assert len(expressions) == len(set(expressions)), "an expression is asked twice"
    assert RECORD["kubernetes"].startswith("v1.")


def test_every_answer_is_the_api_servers() -> None:
    _, spec = SCRIPT.corpus()
    different, cannot = [], []
    for expression, server in ANSWERS:
        mine = SCRIPT.here(expression, spec)
        if isinstance(mine, str) and mine.startswith("cannot say"):
            cannot.append(expression)
        elif not SCRIPT.same(server, mine):
            different.append((expression, server, mine))
    assert not different, different[:5]
    assert len(cannot) == CANNOT_SAY, cannot


def test_the_record_holds_every_kind_of_answer() -> None:
    kinds = {str(a).split(":")[0] for _, a in ANSWERS}
    assert kinds == {"True", "False", "error", "refused"}
    assert sum(a is False for _, a in ANSWERS) > 100
    assert sum(str(a).startswith("error") for _, a in ANSWERS) > 60


def test_an_answer_the_server_never_gives_is_counted_not_hidden() -> None:
    """kube-noob has no type checker. A policy the server refuses to store gets an answer here that means nothing."""
    _, spec = SCRIPT.corpus()
    unchecked = [e for e, a in ANSWERS if SCRIPT.unchecked(a, SCRIPT.here(e, spec))]
    assert 0 < len(unchecked) < 20, unchecked


@pytest.mark.parametrize(
    ("expression", "want"),
    [
        ("true || object.nope", True),  # an error on one side of || is taken in when the other side decides
        ("false && object.nope", False),
        ("[1, 2].exists(x, x / 0 == 1 || x == 2)", True),
        ("has(object.metadata.name)", True),
        ("has(object.spec)", False),
        ("object.?spec.?replicas.orValue(1) == 1", True),
        ("quantity('1Ki').compareTo(quantity('1024')) == 0", True),
        ("quantity('0.0000000001').compareTo(quantity('1n')) == 0", True),  # rounded up to a billionth
        ("duration('1h30m') == duration('90m')", True),
        ("string(1000000.0) == '1e+06'", True),
        ("'a\\nb'.matches('a$')", False),  # RE2's $ is the end of the text
    ],
)
def test_what_is_easy_to_get_wrong(expression: str, want: bool) -> None:
    assert cel.evaluate(expression, {"object": {"metadata": {"name": "x"}}}) is want


@pytest.mark.parametrize(
    "expression",
    [
        "1 / 0 == 1",
        "object.nope == 1",
        "int('x') == 1",
        "[1][5] == 1",
        "{}['k'] == 1",
        "duration('1d') == duration('1h')",
    ],
)
def test_what_fails_on_the_server_fails_here(expression: str) -> None:
    with pytest.raises(cel.CelError):
        cel.evaluate(expression, {"object": {}})


@pytest.mark.parametrize("expression", ["1 +", "a b", "(1", "'open", "1 ? 2"])
def test_what_is_not_cel_is_said_to_be_none(expression: str) -> None:
    with pytest.raises(cel.CelSyntaxError):
        cel.evaluate(expression, {})


def test_what_is_only_known_in_a_cluster_is_not_guessed() -> None:
    with pytest.raises(cel.Unsupported):
        cel.evaluate("who.username == 'x'", {"who": cel.Unknown("who asks")})
    # ...and only when it is read
    assert cel.evaluate("true || who.username == 'x'", {"who": cel.Unknown("who asks")}) is True


def test_a_variable_is_worked_out_once_and_keeps_its_error() -> None:
    names: dict[str, Any] = {"object": {"spec": {"n": 2}}}
    v = cel.lazy({"double": "object.spec.n * 2", "bad": "object.spec.nope", "more": "variables.double + 1"}, names)
    names["variables"] = v
    assert cel.evaluate("variables.more == 5", names) is True
    for _ in range(2):
        with pytest.raises(cel.CelError):
            cel.evaluate("variables.bad == 1", names)


def test_an_expression_that_never_ends_is_stopped() -> None:
    big = "[" + ",".join("1" for _ in range(2000)) + "]"
    with pytest.raises((cel.CelError, cel.Unsupported)):
        cel.evaluate(f"{big}.all(a, {big}.all(b, {big}.all(c, a + b + c > 0)))", {})


# -- a policy and its bindings ---------------------------------------------------------------------------------------


def _policy(expression: str, **more: Any) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "failurePolicy": "Fail", "validations": [{"expression": expression, "message": "no"}],
        "matchConstraints": {"resourceRules": [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["pods"],
        }]},
    }  # fmt: skip
    spec.update(more)
    return {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "p"}, "spec": spec}  # fmt: skip


def _binding(*actions: str, **more: Any) -> dict[str, Any]:
    spec: dict[str, Any] = {"policyName": "p", "validationActions": list(actions or ["Deny"])}
    spec.update(more)
    return {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "b"}, "spec": spec}  # fmt: skip


POD = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web", "namespace": "shop", "labels": {"app": "web"}},
       "spec": {"hostNetwork": True, "containers": [{"name": "c", "image": "nginx"}]}}  # fmt: skip
SHOP = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop", "labels": {"team": "a"}}}


def test_a_refusal_an_allowance_and_a_policy_that_does_not_look() -> None:
    deny = _policy("!has(object.spec.hostNetwork) || !object.spec.hostNetwork")
    assert vap.decide(deny, [_binding()], vap.Request(POD)).outcome == "denied"
    assert vap.decide(_policy("true"), [_binding()], vap.Request(POD)).outcome == "allowed"
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s", "namespace": "shop"}}
    assert vap.decide(deny, [_binding()], vap.Request(service)).outcome == "not-matched"
    assert vap.decide(deny, [_binding()], vap.Request(POD, operation="DELETE")).outcome == "not-matched"
    assert vap.decide(deny, [], vap.Request(POD)).outcome == "not-matched"  # no binding: it does nothing


def test_warn_and_audit_do_not_refuse() -> None:
    assert vap.decide(_policy("false"), [_binding("Warn")], vap.Request(POD)).outcome == "warned"
    assert vap.decide(_policy("false"), [_binding("Audit")], vap.Request(POD)).outcome == "audited"
    assert vap.decide(_policy("false"), [_binding("Warn"), _binding("Deny")], vap.Request(POD)).outcome == "denied"


def test_an_expression_that_fails_refuses_unless_the_policy_says_ignore() -> None:
    d = vap.decide(_policy("object.spec.nope == 1"), [_binding()], vap.Request(POD))
    assert d.outcome == "denied" and d.violations[0].error
    ignore = _policy("object.spec.nope == 1", failurePolicy="Ignore")
    assert vap.decide(ignore, [_binding()], vap.Request(POD)).outcome == "allowed"


def test_the_namespace_decides_only_when_it_is_known() -> None:
    chosen = _binding(matchResources={"namespaceSelector": {"matchLabels": {"team": "a"}}})
    assert vap.decide(_policy("false"), [chosen], vap.Request(POD, namespace=SHOP)).outcome == "denied"
    other = dict(SHOP, metadata={"name": "shop", "labels": {"team": "b"}})
    assert vap.decide(_policy("false"), [chosen], vap.Request(POD, namespace=other)).outcome == "not-matched"
    unknown = vap.decide(_policy("false"), [chosen], vap.Request(POD))
    assert unknown.outcome == "undetermined" and unknown.unknown
    by_name = _binding(matchResources={"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "shop"}}})
    assert vap.decide(_policy("false"), [by_name], vap.Request(POD)).outcome == "denied"


def test_who_asks_is_not_guessed() -> None:
    reads = _policy("request.userInfo.username == 'admin'")
    assert vap.decide(reads, [_binding()], vap.Request(POD)).outcome == "undetermined"
    assert vap.decide(reads, [_binding()], vap.Request(POD, user={"username": "admin"})).outcome == "allowed"
    # a refusal that is certain stands whatever else could not be told
    both = _policy("request.userInfo.username == 'admin'")
    both["spec"]["validations"].insert(0, {"expression": "false"})
    told = vap.decide(both, [_binding()], vap.Request(POD))
    assert told.outcome == "denied" and told.unknown


def test_match_conditions_variables_and_messages() -> None:
    p = _policy(
        "variables.net == false",
        matchConditions=[{"name": "labelled", "expression": "has(object.metadata.labels)"}],
        variables=[{"name": "net", "expression": "object.spec.?hostNetwork.orValue(false)"}],
    )
    p["spec"]["validations"][0]["messageExpression"] = "'pod ' + object.metadata.name + ' shares the host network'"
    d = vap.decide(p, [_binding()], vap.Request(POD))
    assert d.outcome == "denied" and d.violations[0].message == "pod web shares the host network"
    bare = {**POD, "metadata": {"name": "web", "namespace": "shop"}}
    assert vap.decide(p, [_binding()], vap.Request(bare)).outcome == "not-matched"


def test_a_parameter_that_is_not_given_is_not_assumed() -> None:
    p = _policy("object.spec.containers.size() <= params.data.max", paramKind={"apiVersion": "v1", "kind": "ConfigMap"})
    b = _binding(paramRef={"name": "limits", "namespace": "shop", "parameterNotFoundAction": "Deny"})
    assert vap.decide(p, [b], vap.Request(POD)).outcome == "undetermined"
    limits = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "limits", "namespace": "shop"},
              "data": {"max": 0}}  # fmt: skip
    assert vap.decide(p, [b], vap.Request(POD), [limits]).outcome == "denied"
    # Files are not the cluster: a parameter that is not among them may be there, and nothing is decided.
    assert vap.decide(p, [b], vap.Request(POD), []).outcome == "undetermined"
    # Where the parameters given are all there are, a missing one is missing: Deny refuses and Allow skips.
    assert vap.decide(p, [b], vap.Request(POD), [], complete=True).outcome == "denied"
    b["spec"]["paramRef"]["parameterNotFoundAction"] = "Allow"
    assert vap.decide(p, [b], vap.Request(POD), [], complete=True).outcome == "not-matched"
    assert vap.decide(p, [b], vap.Request(POD), []).outcome == "undetermined"
    # A parameter written without a namespace is one of `default`, and not of whichever namespace asks.
    stray = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "limits"}, "data": {"max": 0}}
    del b["spec"]["paramRef"]["namespace"]
    assert vap.decide(p, [b], vap.Request(POD), [stray]).outcome == "undetermined"


def test_every_namespace_has_the_label_of_its_own_name() -> None:
    """The API server sets ``kubernetes.io/metadata.name`` on every namespace, and nobody writes it in a file. A
    binding that selects a namespace by name selects by it, as every compiled Kyverno ``Policy`` does."""
    by_name = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "shop"}}}
    p = _policy("false")
    assert vap.decide(p, [_binding(matchResources=by_name)], vap.Request(POD, namespace=SHOP)).outcome == "denied"
    other = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "other"}}
    assert vap.decide(p, [_binding(matchResources=by_name)], vap.Request(POD, namespace=other)).outcome == "not-matched"
    reads = _policy('namespaceObject.metadata.labels["kubernetes.io/metadata.name"] != "shop"')
    assert vap.decide(reads, [_binding()], vap.Request(POD, namespace=SHOP)).outcome == "denied"


def test_a_policy_for_another_version_of_the_kind_is_not_said_to_look_away() -> None:
    """``matchPolicy: Equivalent`` is the default: a rule for autoscaling/v2 is asked about a v1 autoscaler too, of
    the object as converted. What that object holds is not in the file, so nothing is decided."""
    hpa = {"apiVersion": "autoscaling/v1", "kind": "HorizontalPodAutoscaler",
           "metadata": {"name": "h", "namespace": "shop"}, "spec": {"maxReplicas": 10}}  # fmt: skip
    p = _policy("object.spec.maxReplicas <= 5")
    rule = p["spec"]["matchConstraints"]["resourceRules"][0]
    rule.update(apiGroups=["autoscaling"], apiVersions=["v2"], resources=["horizontalpodautoscalers"])
    told = vap.decide(p, [_binding()], vap.Request(hpa))
    assert told.outcome == "undetermined" and "another version" in told.unknown[0]
    p["spec"]["matchConstraints"]["matchPolicy"] = "Exact"
    assert vap.decide(p, [_binding()], vap.Request(hpa)).outcome == "not-matched"


def test_a_kind_that_is_not_kubernetes_own_and_names_no_namespace_is_not_taken_for_cluster_wide() -> None:
    widget = {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "w"}}
    p = _policy("false")
    p["spec"]["matchConstraints"]["resourceRules"][0].update(apiGroups=["example.com"], resources=["widgets"])
    chosen = {"namespaceSelector": {"matchLabels": {"env": "prod"}}}
    told = vap.decide(p, [_binding(matchResources=chosen)], vap.Request(widget))
    assert told.outcome == "undetermined" and "lives in a namespace" in told.unknown[0]


def test_a_match_condition_that_is_false_wins_over_one_that_failed() -> None:
    failing, false = {"name": "a", "expression": 'object.spec.nope == "x"'}, {"name": "b", "expression": "false"}
    assert vap.decide(_policy("false", matchConditions=[failing, false]), [_binding()], vap.Request(POD)).outcome == (
        "not-matched"
    )
    assert vap.decide(_policy("false", matchConditions=[false, failing]), [_binding()], vap.Request(POD)).outcome == (
        "not-matched"
    )
    alone = vap.decide(_policy("true", matchConditions=[failing]), [_binding()], vap.Request(POD))
    assert alone.outcome == "denied" and "match condition failed" in alone.violations[0].message


def test_a_kind_that_is_not_built_in_is_a_guess_and_is_said_to_be() -> None:
    widget = {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "w", "namespace": "shop"}}
    p = _policy("false")
    p["spec"]["matchConstraints"]["resourceRules"][0].update(apiGroups=["example.com"], resources=["gadgets"])
    assert vap.decide(p, [_binding()], vap.Request(widget)).outcome == "undetermined"
    p["spec"]["matchConstraints"]["resourceRules"][0]["resources"] = ["widgets"]
    assert vap.decide(p, [_binding()], vap.Request(widget)).outcome == "denied"


def test_every_policy_on_one_request() -> None:
    a, b = _policy("true"), _policy("false")
    b["metadata"]["name"] = "q"
    bq = _binding()
    bq["spec"]["policyName"], bq["metadata"]["name"] = "q", "bq"
    total = vap.decide_all([a, b], [_binding(), bq], vap.Request(POD))
    assert total.outcome == "denied" and total.matched == ["p", "q"] and len(total.violations) == 1


# -- found by an independent review ------------------------------------------------------------------------------------


def _says(expression: str, **spec: object) -> object:
    try:
        return cel.evaluate(expression, {"object": {"spec": spec}})
    except cel.Unsupported as exc:
        return f"cannot say: {exc}"
    except cel.CelError as exc:
        return f"error: {exc}"


def test_a_pattern_that_python_would_never_finish_is_answered() -> None:
    assert _says("object.spec.a.matches('^(a+)+$')", a="a" * 71 + "!") is False
    assert _says("object.spec.a.matches('^(a|aa)+$')", a="a" * 71 + "!") is False


def test_what_would_fill_the_memory_is_not_said() -> None:
    assert str(_says("lists.range(3000000000).size() > 0")).startswith("cannot say")
    grown = "object.spec.a" + '.replace("a", "aaaaaaaaaa")' * 9
    assert str(_says(grown, a="aaaaaaaaaa")).startswith("cannot say")
    assert str(_says("(object.spec.a + object.spec.a).size() > 0", a="a" * 2_500_000)).startswith("cannot say")
    assert _says('object.spec.a.replace("a", "bb") == "bbbb"', a="aa") is True


def test_pythons_own_failures_are_not_the_servers_answers() -> None:
    assert _says('object.spec.a.split("", 2) == ["a", "bc"]', a="abc") is True
    assert str(_says("int(object.spec.a) > 0", a="9" * 5000)).startswith("error")  # past 64 bits, as Go says
    assert str(_says("uint(object.spec.a) > 0u", a="١٢٣")).startswith("error")  # digits, not ASCII's
    assert str(_says("quantity(object.spec.a).isGreaterThan(quantity('1'))", a="9" * 1_000_000))[:6] in {
        "cannot",
        "True",
    }
    with pytest.raises(cel.CelSyntaxError):
        cel.evaluate('"\\UFFFFFFFF" == "x"'.replace("\\\\", "\\"), {})


def test_small_things_go_does_its_own_way() -> None:
    assert str(_says("object.spec.min % object.spec.m1 == 0", min=-(2**63), m1=-1)).startswith("error")
    assert _says('object.spec.a.trim() == "a"', a="\x1fa") is False  # a control character is no white space to Go
    assert _says('object.spec.a.trim() == "a"', a="\u00a0a\t") is True
    assert _says("bool(object.spec.a)", a="T") is True
    assert _says("int(timestamp(object.spec.a)) == -1", a="1969-12-31T23:59:59.5Z") is True
    assert _says('string(timestamp(object.spec.a)) == "2024-01-01T00:00:00.5Z"', a="2024-01-01T00:00:00.5Z") is True
    assert _says('dyn({true: "x"}) == dyn({1: "x"})') is False
    finer = "timestamp(object.spec.a) == timestamp(object.spec.b)"
    assert str(_says(finer, a="2024-01-01T00:00:00.0000001Z", b="2024-01-01T00:00:00.0000002Z")).startswith("cannot")
    assert str(_says('"%.2f".format([object.spec.f]) == "2.68"', f=2.675)).startswith("cannot say")
    assert _says('"%.2f".format([object.spec.f]) == "2.50"', f=2.5) is True
    assert str(_says('object.spec.a.reverse() == "cba"', a="abc")).startswith("error")
    assert _says('object.spec.a.findAll("a*") == ["", "aa", ""]', a="baac") is True


def test_a_constant_that_cannot_be_worked_out_is_found_wherever_it_stands() -> None:
    # An API server works out the conversions of constants when it stores a policy, and stores none that has an error
    # there. Kubernetes 1.35 said "integer overflow" of a policy whose `int(1e+21)` no object would ever have reached.
    for source, why in [
        ("false ? int(1e21) : 0", "integer overflow"),
        ('object.a ? duration(string(int(dyn(1e+21))) + "s") : duration("1s")', "integer overflow"),
        ('[1].exists(x, x == 2 && duration("a") == duration("1s"))', "invalid duration"),
        ('{"a": [uint(-1)]}', "unsigned integer overflow"),
        ('object.a.matches("(") || true', "regular expression"),
    ]:
        assert why in cel.constant_fault(source), source
    for source in ['int(object.a)', 'duration("1h") > duration("1m")', "string(1.5)", 'object.a.matches("^a$")',
                   "[1, 2].map(x, int(x))", "object.b[?int(object.a)]", "-9223372036854775808"]:  # fmt: skip
        assert cel.constant_fault(source) == "", source


def test_an_expression_too_large_to_read_is_not_known_and_no_error_of_the_policy() -> None:
    long = " + ".join(["1"] * 40_000)
    deep = "(" * 250 + "true" + ")" * 250
    for source in (long, deep):
        for what in (cel.Unsupported, cel.CelSyntaxError):
            with pytest.raises(what):
                cel.evaluate(source, {})
        assert vap.decide(_policy(source), [_binding()], vap.Request(POD)).outcome == "undetermined"
    with pytest.raises(cel.CelSyntaxError) as wrong:
        cel.evaluate("1 +", {})
    assert not isinstance(wrong.value, cel.Unsupported)


def test_a_message_is_said_as_the_server_says_it() -> None:
    def said(expression: str) -> str:
        p = _policy("false")
        p["spec"]["validations"][0].update(message=" the policy's own ", messageExpression=expression)
        return str(vap.decide(p, [_binding()], vap.Request(POD)).violations[0].message)

    assert said("' no: ' + ''") == "no:"
    # A blank, one with a line break in it, or one longer than 5 KiB is not said, and the policy's own words are.
    for not_said in ("'  '", "'a\\nb'", "['" + "a" * 100 + "'].map(x, " + " + ".join(["x"] * 60) + ")[0]"):
        assert said(not_said) == "the policy's own", not_said[:20]
