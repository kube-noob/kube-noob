"""Kyverno's variables worked out here (G658): the answers Kyverno 1.19.2 itself gave are replayed, and the
behaviours that are not the JMESPath of the specification are each held by name."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from kube_noob import kyverno_vars as kv
from kube_noob.kyverno_jmespath import parse

ANSWERS = Path(__file__).parent / "data" / "kyverno_vars_answers.json"


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return float(a) == float(b)
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    return type(a) is type(b) and bool(a == b)


def _no_number_in(value: Any) -> bool:
    if isinstance(value, float):
        return math.isnan(value) or math.isinf(value)
    if isinstance(value, dict):
        return any(_no_number_in(v) for v in value.values())
    return isinstance(value, list) and any(_no_number_in(v) for v in value)


def _ask(case: dict[str, Any]) -> Any:
    data = kv.read(case["d"], whole=bool(case.get("k")))
    if "c" in case:
        return kv.holds(case["c"], data, case.get("op", ""))
    if "el" in case:  # one element of a foreach, as the generate controller puts it into the context
        found = kv.elements(case["el"], data)
        if case["i"] >= len(found) or found[case["i"]] is None:
            raise kv.KyvernoError("no such element")
        return kv.substitute(kv.read(case["s"]), kv.with_element(data, found[case["i"]], case["i"]))
    if "q" in case:
        return kv.evaluate(parse(case["q"]), data)
    return kv.substitute(kv.read(case["s"]), data, case.get("op", ""))


def test_every_recorded_answer_of_kyverno_is_given_again() -> None:
    cases = json.loads(ANSWERS.read_text(encoding="utf-8"))["cases"]
    values = errors = 0
    for case in cases:
        want = case["want"]
        if want["ok"]:
            got = _ask(case)
            if "unmarshalable" in want:
                assert _no_number_in(got), case  # a NaN or an infinity, which Go's JSON does not write
            else:
                assert _same(got, want["v"]), (case, got)
            values += 1
        else:
            with pytest.raises(kv.KyvernoError):
                _ask(case)
            errors += 1
    # The file must hold both kinds, and enough of each to mean something.
    assert values >= 200 and errors >= 200, (values, errors)


def q(text: str, data: Any = None, now: str | None = None) -> Any:
    return kv.search(text, kv.read(data if data is not None else {}), now)


def test_a_field_that_is_missing_at_the_top_is_an_error_and_not_null() -> None:
    with pytest.raises(kv.KyvernoError):
        q("a.b", {"a": {}})
    with pytest.raises(kv.KyvernoError):
        q("a[0].b", {"a": [{}]})


def test_a_missing_field_is_null_where_the_walk_takes_it_for_null() -> None:
    assert q("a.b || 'x'", {"a": {}}) == "x"
    assert q("[a, b]", {"a": 1}) == [1.0, None]
    assert q("a | b", {}) is None
    assert q("a[*].b", {"a": [{}]}) == []
    assert q("a.b.c", {"a": None}) is None


def test_the_right_side_of_and_hands_a_missing_field_up() -> None:
    with pytest.raises(kv.KyvernoError):
        q("a && b", {"a": 1})


def test_compare_answers_a_go_int_that_equals_no_number() -> None:
    assert q("compare('a', 'b') == `-1`") is False
    assert q("to_string(compare('a', 'b'))") == "-1"
    assert q("compare('a', 'b') < `0`") is None


def test_what_items_answers_is_no_plain_list_to_a_function() -> None:
    assert q("items(a, 'k', 'v')[0].k", {"a": {"x": 1}}) == "x"
    assert q("length(items(a, 'k', 'v'))", {"a": {"x": 1, "y": 2}}) == 2
    with pytest.raises(kv.KyvernoError):
        q("lookup(items(a, 'k', 'v'), `0`)", {"a": {"x": 1}})
    with pytest.raises(kv.NotFollowed):
        q("reverse(items(a, 'k', 'v'))", {"a": {"x": 1}})


def test_the_order_of_a_map_is_not_followed_and_what_does_not_need_it_is() -> None:
    data = {"a": {"x": 1, "y": 2}}
    with pytest.raises(kv.NotFollowed):
        q("keys(a)", data)
    with pytest.raises(kv.NotFollowed):
        q("a.*", data)
    assert q("sort(keys(a))", data) == ["x", "y"]
    assert q("length(values(a))", data) == 2
    assert q("keys(a)", {"a": {"x": 1}}) == ["x"]


def test_a_panic_of_kyverno_is_not_followed() -> None:
    with pytest.raises(kv.NotFollowed):
        q("contains(`[[1]]`, `[1]`)")
    with pytest.raises(kv.NotFollowed):
        q("merge(`1`)")


def test_numbers_are_written_as_go_writes_them() -> None:
    assert q("to_string(@)", {"a": 1e-7, "b": 1e21, "c": 5, "d": 0.1}) == '{"a":1e-7,"b":1e+21,"c":5,"d":0.1}'
    assert kv.substitute("{{a}}-{{b}}", kv.read({"a": 1e-7, "b": 123456789012345678})) == "1e-07-123456789012345680"
    assert q('to_string(`"<&>"`)') == "<&>"
    assert q('to_string([`"<&>"`])') == '["\\u003c\\u0026\\u003e"]'


def test_a_text_with_a_number_is_read_as_a_float32_by_the_functions_that_take_both() -> None:
    assert q("regex_match('16777216', `16777217`)") is True
    assert q("object_from_lists(`[0.1, true]`, `[1, 2]`)") == {"0.1": 1.0, "true": 2.0}


def test_durations_and_times_are_go_s() -> None:
    assert q("time_diff('2023-01-01T00:00:00Z', '2023-01-01T00:00:00.5Z')") == "500ms"
    assert q("time_add('2023-01-01T00:00:00+00:00', '1h')") == "2023-01-01T01:00:00Z"
    assert q("time_utc('2023-01-01T00:00:00,5+02:00')") == "2022-12-31T22:00:00Z"
    assert q("multiply('1h', `1.5`)") == "1h30m0s"
    assert q("time_to_cron('2024-02-29T23:59:59+02:00')") == "59 23 29 2 4"
    with pytest.raises(kv.KyvernoError):
        q("time_utc('2023-01-01t00:00:00z')")
    with pytest.raises(kv.KyvernoError):
        q("add('1h', '30m')")  # 30m is a quantity to Kubernetes, and a duration plus a quantity is an error


def test_arithmetic_on_a_quantity_is_not_followed() -> None:
    with pytest.raises(kv.NotFollowed):
        q("add('1', '1m')")


def test_the_time_of_the_run_is_given_or_not_followed() -> None:
    with pytest.raises(kv.NotFollowed):
        q("time_now_utc()")
    assert q("time_now_utc()", now="2026-01-02T03:04:05+01:00") == "2026-01-02T02:04:05Z"
    assert q("time_diff('2026-01-01T00:00:00Z', time_now_utc())", now="2026-01-02T00:00:00Z") == "24h0m0s"
    with pytest.raises(kv.NotFollowed):
        q("time_now()", now="2026-01-02T03:04:05Z")


def test_sort_by_sorts_the_list_where_it_lies_as_kyverno_does() -> None:
    data = kv.read({"a": [{"k": 2}, {"k": 1}]})
    assert kv.substitute("{{ sort_by(a, &k)[0].k }}-{{ a[0].k }}", data) == "1-1"


def test_one_variable_alone_keeps_its_type_and_inside_a_text_it_is_written() -> None:
    data = kv.read({"n": 5, "m": {"a": [1, "x"]}, "s": "t"})
    assert kv.substitute("{{ n }}", data) == 5
    assert kv.substitute("{{ m }}", data) == {"a": [1, "x"]}
    assert kv.substitute("n={{ n }} m={{m}} s={{ s }}", data) == 'n=5 m={"a":[1,"x"]} s=t'
    assert kv.substitute({"k-{{s}}": ["{{n}}", 1, None]}, data) == {"k-t": [5, 1, None]}


def test_an_escaped_variable_is_left_and_loses_its_backslash() -> None:
    assert kv.substitute("\\{{ a }} and {{ a }}", {"a": "x"}) == "{{ a }} and x"


def test_a_variable_in_what_a_variable_brought_is_data_inside_a_text() -> None:
    data = {"evil": "{{ secret }}-x", "secret": "s3"}
    assert kv.substitute("v={{ evil }}", data) == "v={{ secret }}-x"


def test_a_value_that_is_exactly_one_variable_is_followed_once_more_and_a_circle_is_an_error() -> None:
    assert kv.substitute("v={{ a }}", {"a": "{{ b }}", "b": "end"}) == "v=end"
    with pytest.raises(kv.KyvernoError):
        kv.substitute("v={{ a }}", {"a": "{{ b }}", "b": "{{ a }}"})


def test_a_map_or_list_a_variable_brings_is_walked_for_variables_as_kyverno_walks_it() -> None:
    data = {"o": {"inner": "{{ s }}"}, "s": "found"}
    assert kv.substitute("{{ o }}", data) == {"inner": "found"}
    with pytest.raises(kv.KyvernoError):
        kv.substitute("{{ o }}", {"o": {"inner": "{{ missing }}"}})


def test_a_delete_request_reads_the_old_object() -> None:
    data = {"request": {"object": {"n": "new"}, "oldObject": {"n": "old"}}}
    assert kv.substitute("{{ request.object.n }}", data, operation="DELETE") == "old"
    assert kv.substitute("{{ request.object.n }}", data, operation="CREATE") == "new"


def test_a_reference_to_another_field_is_not_followed() -> None:
    with pytest.raises(kv.NotFollowed):
        kv.substitute({"a": "$(./b)", "b": "x"}, {})
    assert kv.substitute("\\$(x)", {}) == "$(x)"


def test_a_document_that_grows_without_end_stops_at_kyverno_s_own_limits() -> None:
    big = "x" * (1 << 20)
    with pytest.raises(kv.KyvernoError, match="output size"):
        kv.substitute(["{{ a }}-"] * 11, {"a": big})
    with pytest.raises(kv.KyvernoError, match="hard limit"):
        kv.substitute(["{{ a }}"] * 5001, {"a": 1})


def test_data_that_names_itself_ends_and_does_not_hang() -> None:
    with pytest.raises((kv.KyvernoError, kv.NotFollowed)):
        kv.substitute("{{ a }}", {"a": {"again": "{{ a }}"}})


def test_an_expression_that_makes_too_much_is_not_followed() -> None:
    data = kv.read({"a": [list(range(200))] * 200})
    text = "a[][]" + " | [@, @, @, @, @, @, @, @][]" * 9
    with pytest.raises(kv.NotFollowed):
        kv.search(text.replace("a[][]", "a[]"), data)


def test_a_text_that_is_no_jmespath_is_kyverno_s_error() -> None:
    with pytest.raises(kv.KyvernoError):
        q("a..b")
    with pytest.raises(kv.KyvernoError):
        q("   ")
    with pytest.raises(kv.KyvernoError):
        q("nosuch(a)")


def test_a_whole_number_goes_out_as_one() -> None:
    assert kv.plain(kv.read({"a": [1, 2.5, True, None, "x"]})) == {"a": [1, 2.5, True, None, "x"]}
    assert isinstance(kv.plain(5.0), int)
    with pytest.raises(kv.KyvernoError):
        kv.plain(q("avg(`[]`)"))


def test_cut_is_by_characters_as_the_released_kyverno_cuts() -> None:
    # Held to `kyverno jp query` of the 1.19.2 release: the Go test program stands in for this library.
    assert q("truncate('héllo', `3`)") == "hél"
    assert q("truncate('abc', `-1`)") == ""
    assert q("truncate('abc', `1.9`)") == "a"
    assert q("truncate('abc', `9`)") == "abc"


def test_a_whole_number_of_a_kubernetes_object_is_no_number_to_kyverno() -> None:
    data = kv.read({"spec": {"replicas": 3, "ratio": 1.5}}, whole=True)
    assert kv.search("spec.replicas > `2`", data) is None
    assert kv.search("spec.replicas == `3`", data) is False
    assert kv.search("spec.ratio > `1`", data) is True
    assert kv.substitute("n={{ spec.replicas }}", data) == "n=3"
    assert kv.plain(kv.substitute("{{ spec.replicas }}", data)) == 3
    with pytest.raises(kv.KyvernoError):
        kv.search("add(spec.replicas, `1`)", data)


def holds(conditions: Any, data: Any = None, **more: Any) -> bool:
    return kv.holds(conditions, kv.read(data if data is not None else {}), **more)


def one(key: Any, operator: str, value: Any) -> dict[str, Any]:
    return {"all": [{"key": key, "operator": operator, "value": value}]}


def test_a_condition_compares_by_the_kind_of_what_its_key_holds() -> None:
    assert holds(one("{{ a }}", "Equals", 1), {"a": 1})
    assert holds(one("{{ a }}", "Equals", "1"), {"a": 1})  # a number against a text reads the text as a number
    assert holds(one("web-7", "Equals", "web-*"))  # two texts: the value is a wildcard
    assert not holds(one("web-*", "Equals", "web-7"))  # and only the value is
    assert holds(one("1h", "Equals", "60m")) and holds(one("1Gi", "Equals", "1024Mi"))
    assert holds(one("{{ a }}", "Equals", []), {"a": []}) and not holds(one("{{ a }}", "Equals", []), {"a": [1]})
    assert holds(one("1h", "GreaterThan", "30m")) and holds(one("{{ a }}", "LessThanOrEquals", "2"), {"a": 2})
    assert holds(one("2Gi", "GreaterThan", "500Mi")) and not holds(one("abc", "GreaterThan", 1))


def test_not_equals_is_not_the_opposite_of_equals_everywhere() -> None:
    assert not holds(one(None, "Equals", "x")) and not holds(one(None, "NotEquals", "x"))


def test_any_is_asked_first_and_stops_at_the_first_that_holds() -> None:
    fails = {"key": "{{ nope }}", "operator": "Equals", "value": 1}
    yes = {"key": 1, "operator": "Equals", "value": 1}
    assert holds({"any": [yes, fails]})
    with pytest.raises(kv.KyvernoError):
        holds({"any": [fails, yes]})
    with pytest.raises(kv.KyvernoError):
        holds({"any": [yes], "all": [fails]})
    assert holds(None) and holds([]) and holds([yes, yes]) and not holds({"any": [{**yes, "value": 2}]})


def test_a_cleanup_policy_asks_all_before_any() -> None:
    fails = {"key": "{{ nope }}", "operator": "Equals", "value": 1}
    no = {"key": 1, "operator": "Equals", "value": 2}
    assert holds({"all": [no], "any": [fails]}, all_first=True) is False
    assert holds({"all": [], "any": []}, all_first=True) is True


def test_an_operator_that_is_not_followed_and_one_that_does_not_exist_are_told_apart() -> None:
    with pytest.raises(kv.NotFollowed):
        holds(one("{{ time_now_utc() }}", "AnyIn", ["a"]))
    with pytest.raises(kv.KyvernoError):
        holds(one("a", "Resembles", "a"))
    with pytest.raises(kv.NotFollowed):
        holds({"any": []})  # read as never or as always by how the policy reached Kyverno
    with pytest.raises(kv.NotFollowed):
        holds(one("1.2.3", "GreaterThan", "1.2.0"))


def test_a_map_of_which_kyverno_holds_more_is_read_field_by_field_and_never_as_a_whole() -> None:
    request = kv.Partial({"namespace": "shop"}, {"userInfo": "who asked is not in a file"}, "request")
    context = kv.Partial({"request": request}, {}, "the context")
    assert kv.search("request.namespace", context) == "shop"
    with pytest.raises(kv.NotFollowed, match="who asked"):
        kv.search("request.userInfo.username", context)
    with pytest.raises(kv.KyvernoError):
        kv.search("request.nosuch", context)
    for whole in ("request", "to_string(request)", "@", "request.* | [0]", "[request]"):
        with pytest.raises(kv.NotFollowed):
            kv.search(whole, context)


# -- the findings of the review of G658 --------------------------------------------------------------------------------


def test_contains_on_a_text_takes_a_text_only_for_part_of_it() -> None:
    # Mutant M41: Kyverno answers false for a needle that is no text, whatever it would look like as one.
    assert q("contains('a1', `1`)") is False
    assert q("contains('a1', '1')") is True
    assert q("contains(`[1]`, '1')") is False and q("contains(`[1]`, `1`)") is True


def test_a_text_that_doubles_is_stopped_by_its_size_and_not_by_the_count_of_values() -> None:
    # RTG-16: forty doublings of a text are one value each time and a terabyte in all.
    doubled = "name" + " | join('', [@, @, @, @])" * 40
    with pytest.raises(kv.NotFollowed, match="more values"):
        q(f"length({doubled})", {"name": "abcdefgh"})
    assert q("length(name | join('', [@, @, @, @]))", {"name": "abcdefgh"}) == 32


def test_what_is_only_partly_known_is_read_field_by_field_and_never_used_whole() -> None:
    # RTG-06: a map or list with something held back inside is itself held back, all the way up.
    inner = kv.Partial({"name": "c", "ports": kv.PartialList([kv.Partial({"p": 80.0}, {"protocol": "set elsewhere"})])},
                       {"args": "masked"})  # fmt: skip
    data = {"spec": kv.Partial({"containers": kv.PartialList([inner])}, {})}
    assert q("spec.containers[0].name", data) == "c"
    assert q("spec.containers[0].ports[0].p", data) == 80.0
    assert q("spec.containers[*].name", data) == ["c"]
    assert q("spec.containers[?name == 'c'].name | [0]", data) == "c"
    assert q("spec.containers[*].ports[*].p", data) == [[80.0]]
    # How many there are is known, and whether any of them is one.
    assert q("length(spec.containers)", data) == q("spec.containers[?name == 'c'] | length(@)", data) == 1.0
    assert q("spec.containers[?name == 'd'] || 'none'", data) == "none"
    assert q("type(spec.containers[0])", data) == "object"
    assert q("spec.containers[?name == 'c'] | [0].name", data) == "c"
    for whole in ("spec", "spec.containers", "spec.containers[0]", "to_string(spec.containers)", "spec.containers[*]",
                  "length(spec.containers[0])", "spec.containers[0].ports", "[spec.containers[0]]",
                  "spec.containers[:1]",
                  "spec.containers[0].args", "spec.containers[0].ports[0].protocol", "{a: spec}", "spec.*",
                  "spec.containers[?name == 'c']"):  # fmt: skip
        with pytest.raises(kv.NotFollowed):
            q(whole, data)


def test_a_number_alone_goes_into_a_foreach_through_json_and_a_map_as_it_is() -> None:
    # RTG-01.
    data = kv.read({"l": [{"n": 1}, 2, -0.0, "t"]}, whole=True)
    found = kv.elements("l", data)
    with pytest.raises(kv.KyvernoError):  # an integer of Go has no type JMESPath knows
        kv.search("type(element.n)", kv.with_element(data, found[0], 0))
    assert kv.search("type(element)", kv.with_element(data, found[1], 1)) == "number"
    assert kv.search("to_string(element)", kv.with_element(data, found[2], 2)) == "-0"
    assert kv.search("element", kv.with_element(data, found[3], 3)) == "t"
    with pytest.raises(kv.KyvernoError):
        kv.search("type(elementIndex)", kv.with_element(data, found[3], 3))


def test_a_hash_no_system_in_fips_mode_works_out_is_not_followed() -> None:
    for name in ("sha1", "md5"):
        with pytest.raises(kv.NotFollowed, match="FIPS"):
            kv.search(f"{name}('a')", {})
    assert len(kv.search("sha256('a')", {})) == 64
