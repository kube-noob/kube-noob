"""`posture queries` (G684): rules for the audit log in the language of the store that holds it.

scripts/queries_store_test.py holds every query to a real Loki, Elasticsearch and OpenSearch. Here the queries for the
last two run on a small reading of their language, and those for Loki are held to what was seen to work there."""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, detections, queries
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
ROOT = Path(__file__).parents[1]


def files(*found: Any) -> list[Any]:
    """Rules, each given as its detection."""
    source = {"product": "kubernetes", "service": "audit"}
    docs = [{"title": f"rule {i}", "id": f"r{i}", "logsource": source, "level": "high", "detection":
             d if "condition" in d else {"sel": d, "condition": "sel"}} for i, d in enumerate(found)]  # fmt: skip
    return [("r.yml", load_documents("\n---\n".join(map(json.dumps, docs))))]


def own() -> list[Any]:
    return [("rules.yml", load_documents(detections.own_rules()))]


def one(detection: Any, kind: str = "loki", **more: Any) -> Any:
    report, _ = queries.report(files(detection), kind, **more)
    assert report["queries"], report["notDetermined"]
    return report["queries"][0]["query"]


def cannot(detection: Any, kind: str = "loki", **more: Any) -> str:
    report, _ = queries.report(files(detection), kind, **more)
    assert report["queries"] == [] and queries.exit_code(report) in (1, 5)
    return str(report["notDetermined"][0]["what"])


# ------------------------------------------------------------------------------------------------- Elasticsearch


def values(at: Any, steps: list[str]) -> list[Any]:
    """What an index has under a name with dots: every split of it, and every value of a list."""
    if isinstance(at, list):
        return [v for x in at for v in values(x, steps)]
    if not steps:
        return [] if at is None or isinstance(at, dict) else [at]
    if not isinstance(at, dict):
        return []
    return [v for i in range(1, len(steps) + 1) if (key := ".".join(steps[:i])) in at
            for v in values(at[key], steps[i:])]  # fmt: skip


def said(v: Any) -> str:
    return json.dumps(v) if isinstance(v, bool) else str(v)


def found(query: Obj, event: Obj) -> bool:
    ((kind, how),) = query.items()
    if kind == "bool":
        return (all(found(x, event) for x in how.get("filter", []))
                and not any(found(x, event) for x in how.get("must_not", []))
                and ("should" not in how or any(found(x, event) for x in how["should"])))  # fmt: skip
    if kind == "exists":
        return bool(values(event, how["field"].split(".")))
    ((name, ask),) = how.items()
    held = values(event, name.split("."))
    if kind == "range":
        ((sign, n),) = ask.items()
        return any({"lt": v < n, "lte": v <= n, "gt": v > n, "gte": v >= n}[sign] for v in held)
    texts, want = [said(v) for v in held], said(ask["value"])
    if ask.get("case_insensitive"):
        texts, want = [t.lower() for t in texts], want.lower()
    if kind == "term":
        return want in texts
    if kind == "prefix":
        return any(t.startswith(want) for t in texts)
    assert kind == "wildcard"
    pattern = re.sub(r"\\(.)|([\[\]])", lambda m: f"[{m[1] or m[2]}]", want)
    return any(fnmatch.fnmatchcase(t, pattern) for t in texts)


def test_the_queries_find_what_the_rules_find() -> None:
    events = [x for t in detections.recordings()[1] for x in t.lines]
    rules, _ = detections.rules(own(), detections._Names({}))
    asked = queries.report(own(), "elasticsearch")[0]
    assert asked["verdict"] == "ok" and len(asked["queries"]) == len(rules) == 23
    for r, q in zip(rules, asked["queries"], strict=True):
        want = [bool(r.on(detections._Line(e, whole=True))) for e in events]
        assert [found(q["query"], e) for e in events] == want and any(want), r.title


def test_random_rules_are_the_same_or_are_not_written() -> None:
    held = json.loads((ROOT / "tests" / "data" / "sigma_answers.json").read_text(encoding="utf-8"))
    report, _ = queries.report(files(*(d for d, _ in held["rules"])), "elasticsearch")
    answers = {f"r{i}": a for i, (_, a) in enumerate(held["rules"])}
    for q in report["queries"]:
        assert "".join("1" if found(q["query"], e) else "0" for e in held["events"]) == answers[q["rule"]], q
    assert len(report["queries"]) > 200
    loki, _ = queries.report(files(*(d for d, _ in held["rules"])), "loki")
    assert len(loki["queries"]) > 250


@pytest.mark.parametrize(("detection", "query"), [
    ({"verb": "get"}, {"term": {"verb": {"value": "get", "case_insensitive": True}}}),
    ({"verb|cased": "get"}, {"term": {"verb": {"value": "get"}}}),
    ({"objectRef.name": "7"}, {"term": {"objectRef.name": {"value": "7"}}}),
    ({"responseStatus.code": 403}, {"term": {"responseStatus.code": {"value": 403}}}),
    ({"responseStatus.code": "403"}, {"term": {"responseStatus.code": {"value": 403}}}),
    ({"responseStatus.code|gte": 400}, {"range": {"responseStatus.code": {"gte": 400}}}),
    ({"requestURI|cased|startswith": "/api"}, {"prefix": {"requestURI": {"value": "/api"}}}),
    ({"requestURI|cased|contains": r"a?b\*"}, {"wildcard": {"requestURI": {"value": r"*a?b\**"}}}),
    ({"objectRef.name": "*"}, {"exists": {"field": "objectRef.name"}}),
    ({"objectRef.name": None}, {"bool": {"must_not": [{"exists": {"field": "objectRef.name"}}]}}),
    ({"requestObject.spec.hostPID": True},
     {"term": {"requestObject.spec.hostPID": {"value": "true", "case_insensitive": True}}}),
    ({"requestObject.spec.x": 1000650000}, {"term": {"requestObject.spec.x": {"value": "1000650000"}}}),
    ({"responseStatus.code": 403.0}, {"term": {"responseStatus.code": {"value": 403}}}),
    ({"impersonatedUser|exists": True}, {"exists": {"field": "impersonatedUser.username"}}),
    ({"requestObject|exists": True}, {"exists": {"field": "requestObject"}}),
])  # fmt: skip
def test_what_is_asked_of_elasticsearch(detection: Any, query: Any) -> None:
    assert one(detection, "elasticsearch") == query


@pytest.mark.parametrize(("detection", "why"), [
    ({"verb|re": "^g"}, "a regular expression"), ({"sourceIPs|cidr": "10.0.0.0/8"}, "a network"),
    (["word"], "a search word without a field"), ({"verb|fieldref": "level"}, "held to another field"),
    ({"user|contains": "x"}, "user holds other fields"), ({"verb": 7}, "is a text, and is asked for 7"),
    ({"responseStatus.code": "4*"}, "is a number to the index"), ({"verb": "gét"}, "letters outside ASCII"),
    ({"requestReceivedTimestamp|startswith": "2026"}, "is a time to the index"),
    ({"stage|gt": 7}, "more or less than something"), ({"requestObject.spec.x|gt": 7}, "more or less than something"),
    ({"requestObject.spec.x|exists": True}, "does not tell a field that is not there"),
    ({"requestObject.spec.x": "*"}, "does not tell a field that is not there"),
    ({"requestObject.spec.x|contains": "a"}, "finds only a whole value or the start of one"),
    ({"requestObject.spec.x": "a?"}, "finds only a whole value or the start of one"),
    ({"annotations|exists": True}, "whether annotations is there"),
    ({"verb": "a\u200bb"}, "a character that is not seen"),
    ({"responseStatus.code": "9007199254740993"}, "is a number to the index"),
    ({"responseStatus.code|lt": float("inf")}, "more than 15 digits"),
])  # fmt: skip
def test_what_elasticsearch_cannot_be_asked_is_not_written(detection: Any, why: str) -> None:
    assert why in cannot(detection, "elasticsearch")


def test_the_mapping_has_the_fields_that_are_asked_for() -> None:
    _, out = queries.report(files({"requestURI|contains": "x", "responseStatus.code": 403, "verb": "get",
                                   "requestObject.spec.hostPID": True, "user.groups": "a"}),
                            "elasticsearch", under="kubernetes.audit")  # fmt: skip
    top = out["kube-noob-audit-mapping.json"]["mappings"]
    assert top["dynamic"] is False  # an event has more fields than an index takes
    event = top["properties"]["kubernetes"]["properties"]["audit"]["properties"]
    assert event == {
        # A patch may hold anything anywhere, and one field for each value would refuse the event for it.
        "requestObject": {"type": "flattened", "ignore_above": 8191, "depth_limit": 1000},
        "requestReceivedTimestamp": {"type": "date"}, "requestURI": {"type": "wildcard"},
        "responseStatus": {"properties": {"code": {"type": "long"}}}, "verb": {"type": "keyword"},
        "user": {"properties": {"groups": {"type": "keyword"}, "username": {"type": "keyword"}}}}  # fmt: skip
    asked = out["kube-noob-audit-queries.json"][0]["query"]["bool"]["filter"]
    assert all("kubernetes.audit." in json.dumps(x) for x in asked)


# ------------------------------------------------------------------------------------------------- the index


def index(**fields: Any) -> Obj:
    return {"audit-1": {"mappings": {"dynamic": False, "properties": fields}}}


KEYWORD = {"type": "keyword"}
SPEC = {"requestObject": {"properties": {"spec": {"type": "nested", "properties": {"hostPID": {"type": "boolean"}}}}}}


@pytest.mark.parametrize(("detection", "fields", "why"), [
    ({"verb": "get"}, {"verb": {"type": "text"}}, "is cut into words"),
    ({"verb": "get"}, {}, "is not in the index"),
    ({"verb": "get"}, {"verb": {"type": "keyword", "index": False, "doc_values": False}}, "(index: false)"),
    ({"verb": "get"}, {"verb": {"type": "geo_point"}}, "how that is searched is not known"),
    ({"verb": "get"}, {"verb": {"properties": {"x": KEYWORD}}}, "is an object in the index"),
    ({"objectRef.name": "x"}, {"objectRef": {"enabled": False}}, "(enabled: false)"),
    ({"requestObject.spec.hostPID": True}, SPEC, "is nested"),
    ({"requestObject.kind": "x"}, {"requestObject": {"type": "flattened", "index": False}}, "(index: false)"),
    ({"level": "abc"}, {"level": {**KEYWORD, "ignore_above": 2}}, "longer than 2"),
    ({"verb|cased": "get"}, {"verb": {**KEYWORD, "normalizer": "lowercase"}}, "has a normalizer"),
])  # fmt: skip
def test_an_index_that_hides_a_field(detection: Any, fields: Any, why: str) -> None:
    report, _ = queries.report(files(detection), "elasticsearch", held=index(**fields))
    (f,) = [f for f in report["findings"] if f["id"] == "index-is-blind"]
    assert why in f["title"] and "can never fire on this index" in f["title"] and f["severity"] == "high"
    assert queries.exit_code(report) == 1
    keys = [f["acceptAs"] for f in report["findings"]]
    again, _ = queries.report(files(detection), "elasticsearch", held=index(**fields), accepted=keys)
    assert again["verdict"] == "ok"


def test_a_part_that_is_hidden_is_less_than_a_rule_that_is() -> None:
    either = {"a": {"verb": "get"}, "b": {"level": "Request"}, "condition": "a or b"}
    but = {"a": {"verb": "get"}, "b": {"level": "Request"}, "condition": "a and not b"}
    for detection in (either, but):
        report, _ = queries.report(files(detection), "elasticsearch", held=index(verb=KEYWORD))
        (f,) = report["findings"]
        assert f["severity"] == "medium" and "does not see all that it asks for: level" in f["title"]


def test_the_name_that_holds_whole_values_is_taken() -> None:
    text = {"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 256}}}
    held = index(requestURI=text)
    report, _ = queries.report(files({"requestURI|cased|contains": "x"}), "elasticsearch", held=held)
    assert report["queries"][0]["query"] == {"wildcard": {"requestURI.raw": {"value": "*x*"}}}
    (f,) = report["findings"]
    assert f["id"] == "long-values" and "a requestURI longer than 256 characters is not in the index" in f["title"]


def test_a_length_that_matters_is_the_callers_to_choose() -> None:
    def said(detection: Any, **kept: Any) -> list[str]:
        return [f["id"] for f in queries.report(files(detection), "elasticsearch", held=index(**kept))[0]["findings"]]

    short = {**KEYWORD, "ignore_above": 256}
    assert said({"userAgent": "curl"}, userAgent=short) == []  # a longer one is another one
    assert said({"userAgent|startswith": "curl"}, userAgent=short) == ["long-values"]
    assert said({"requestURI|re": "x", "verb": "get"}, requestURI=short, verb=KEYWORD) == []  # it is not written
    assert said({"userAgent": "curl"}, userAgent=KEYWORD) == ["refused-events"]
    assert said({"userAgent": "curl"}, userAgent={"type": "wildcard"}) == []
    assert said({"userAgent|contains": "curl"}, userAgent={"type": "wildcard", "ignore_above": 9}) == ["long-values"]
    assert said({"requestObject.a": "x"}, requestObject={"type": "flattened"}) == ["refused-events"]
    assert said({"verb": "get"}, verb=KEYWORD, x={"dynamic": "strict"}) == ["refused-events"]


@pytest.mark.parametrize(("fields", "why"), [
    ({"requestURI": KEYWORD}, "more than 32766 bytes"),
    ({"requestObject": {"type": "flattened"}}, "a long value or a deep"),
    ({"requestObject": {"type": "flattened", "ignore_above": 9}}, "a long value or a deep object"),
    ({"requestObject": {"type": "flat_object"}}, "as a larger ConfigMap has"),
    ({"requestObject": {"properties": {"a": {"properties": {"b": KEYWORD}}}}}, "in the place of one"),
    ({"requestURI": {"type": "text", "fields": {"keyword": KEYWORD}}}, "more than 32766 bytes"),
    ({"requestURI": {**KEYWORD, "ignore_above": 32766}}, "more than 32766 bytes"),
    ({"requestObject": {"dynamic": False, "properties": {"spec": {"dynamic": True}}}}, "with the first event"),
    ({"requestObject": {"dynamic": True}}, "in the place of one"),
    ({"x": {"dynamic": "strict"}}, "a field that is not in its mapping"),
])  # fmt: skip
def test_an_index_that_refuses_what_a_caller_can_send(fields: Any, why: str) -> None:
    """No rule asks for the field, and none sees an event that is not in the index."""
    report, _ = queries.report(files({"verb": "get"}), "elasticsearch", held=index(verb=KEYWORD, **fields))
    (f,) = report["findings"]
    assert why in f["title"] and f["id"] == "refused-events" and queries.exit_code(report) == 1


def test_the_mapping_that_is_offered_passes() -> None:
    for store in ("elasticsearch", "opensearch"):
        _, out = queries.report(own(), store, under="kubernetes.audit")
        report, _ = queries.report(own(), store, under="kubernetes.audit", held=out["kube-noob-audit-mapping.json"])
        assert report["notDetermined"] == [] and len(report["queries"]) == 23
        said = {f["id"]: [f["title"].split()[0]] for f in report["findings"]}
        # OpenSearch has nothing better.
        assert said == ({"refused-events": ["requestObject"]} if store == "opensearch" else {})


def test_a_key_that_people_name_has_no_field_in_opensearch() -> None:
    rule = {"requestObject.metadata.labels.app": "x"}
    assert "people name the keys below labels" in cannot(rule, "opensearch")
    assert one(rule, "elasticsearch") == {"term": {"requestObject.metadata.labels.app":
                                                   {"value": "x", "case_insensitive": True}}}  # fmt: skip


@pytest.mark.parametrize(("around", "why"), [
    ({"dynamic": "strict"}, "(dynamic: strict)"), ({"type": "flattened"}, "is flattened"),
    ({"type": "flattened", "ignore_above": 32766, "depth_limit": 1000}, "is flattened"),
    ({"dynamic": True}, "with the first"),
])  # fmt: skip
def test_what_is_around_the_event_holds_for_it(around: Any, why: str) -> None:
    held = index(kubernetes={"properties": {"audit": {**around, **({} if "type" in around else
                                                                  {"properties": {"verb": KEYWORD}})}}})  # fmt: skip
    report, _ = queries.report(files({"verb": "get"}), "elasticsearch", under="kubernetes.audit", held=held)
    assert {why in f["title"] for f in report["findings"]} == {True}


def test_an_object_that_has_not_come_yet_and_a_key_for_each_reason() -> None:
    flat = {"type": "flattened", "ignore_above": 8191, "depth_limit": 1000}
    held: Obj = {"i": {"mappings": {"properties": {"verb": KEYWORD, "requestObject": flat}}}}
    ask = files({"verb": "get"})
    (f,) = queries.report(ask, "elasticsearch", held=held)[0]["findings"]
    assert f["title"].startswith("responseObject has a type for single values, or gets one with the first event")
    held["i"]["mappings"]["properties"].update(
        responseObject=flat, x={"dynamic": "strict"}, requestObject={"dynamic": True}
    )
    held["j"] = held["i"]
    found = queries.report(ask, "elasticsearch", held=held)[0]["findings"]
    assert len({f["acceptAs"] for f in found}) == 3 and all(
        f["objects"] == ["i", "j"] for f in found if "patch" in f["title"]
    )
    # Below a field that takes everything nothing gets a type of its own.
    around = {"mappings": {"properties": {"kubernetes": flat}}}
    assert queries.report(ask, "elasticsearch", under="kubernetes", held=around)[0]["verdict"] == "ok"


def test_a_value_and_an_object_in_one_place() -> None:
    report, out = queries.report(files({"annotations.a": "x"}, {"annotations.a.b": "x"}), "elasticsearch")
    assert [q["rule"] for q in report["queries"]] == ["r0"] and "is asked for as well" in report["notDetermined"][0][
        "what"
    ]
    assert out["kube-noob-audit-mapping.json"]["mappings"]["properties"]["annotations"] == {
        "properties": {"a": KEYWORD}
    }


def test_indexes_that_keep_a_field_in_two_ways_are_asked_one_at_a_time() -> None:
    held = {"a": index(verb=KEYWORD)["audit-1"], "b": index(verb={"type": "text", "fields": {"k": KEYWORD}})["audit-1"]}
    assert "do not keep in one way" in cannot({"verb": "get"}, "elasticsearch", held=held)
    held["b"] = held["a"]
    assert one({"verb|cased": "get"}, "elasticsearch", held=held) == {"term": {"verb": {"value": "get"}}}


def test_a_name_with_dots_in_the_mapping_and_a_field_that_a_script_makes() -> None:
    held: Obj = {"mappings": {"dynamic": False, "properties": {"objectRef.name": {"type": "wildcard"}}}}
    assert queries.report(files({"objectRef.name": "x"}), "elasticsearch", held=held)[0]["verdict"] == "ok"
    held["mappings"]["runtime"] = {"objectRef.name": {"type": "keyword"}}
    report, _ = queries.report(files({"objectRef.name": "x"}), "elasticsearch", held=held)
    assert "is a runtime field" in report["findings"][0]["title"]


def test_an_index_that_is_switched_off_as_a_whole() -> None:
    held = {"mappings": {"enabled": False, "properties": {"verb": KEYWORD}}}
    report, _ = queries.report(files({"verb": "get"}), "elasticsearch", held=held)
    assert "can never fire on this index: verb is kept and not indexed" in report["findings"][0]["title"]


def test_an_alias_is_followed_and_a_ring_of_them_ends() -> None:
    fields = {"verb": {"type": "alias", "path": "action"}, "action": KEYWORD}
    assert queries.report(files({"verb": "get"}), "elasticsearch", held=index(**fields))[0]["verdict"] == "ok"
    ring = {"verb": {"type": "alias", "path": "verb"}}
    assert queries.report(files({"verb": "get"}), "elasticsearch", held=index(**ring))[0]["verdict"] == "at-risk"


def test_a_field_that_the_index_has_not_seen_is_not_known() -> None:
    objects = {"requestObject": {"enabled": False}, "responseObject": {"enabled": False}}
    held = {"audit": {"mappings": {"properties": {"level": KEYWORD, **objects}}}}
    report, _ = queries.report(files({"verb": "get"}), "elasticsearch", held=held)
    assert report["findings"] == [] and "has not seen verb yet" in report["notDetermined"][0]["what"]
    assert queries.exit_code(report) == 5


def test_the_types_of_an_index_are_asked_as_they_are() -> None:
    held = index(requestObject={"properties": {"a": {"type": "boolean"}, "b": {"type": "long"}, "c": {"type": "ip"}}})
    ask = {"requestObject.a": "true", "requestObject.b": "80", "requestObject.c": "10.0.0.1"}
    assert one(ask, "elasticsearch", held=held) == {"bool": {"filter": [
        {"term": {"requestObject.a": {"value": True}}}, {"term": {"requestObject.b": {"value": 80}}},
        {"term": {"requestObject.c": {"value": "10.0.0.1"}}}]}}  # fmt: skip
    for path, value, why in (("a", "yes", "true or false"), ("b", "8*", "a number"), ("c", "10.*", "an address")):
        assert why in cannot({f"requestObject.{path}": value}, "elasticsearch", held=held)


@pytest.mark.parametrize("held", [[], {}, {"a": {"settings": {}}}, {"a": 7}])
def test_what_is_no_mapping_is_refused(held: Any) -> None:
    with pytest.raises(ConfigError, match="no mapping in it"):
        queries.report(own(), "elasticsearch", held=held)


# ------------------------------------------------------------------------------------------------- Loki


def stages(query: str) -> list[str]:
    return query.split(" | ")


@pytest.mark.parametrize(("detection", "stage"), [
    ({"verb": "get"}, "kn_verb=~`(?is)^(?:get)$`"), ({"verb|cased": "get"}, "kn_verb=~`(?s)^(?:get)$`"),
    ({"verb": ["get", "list"]}, "kn_verb=~`(?is)^(?:get|list)$`"), ({"objectRef.name": None}, 'kn_objectRef_name=""'),
    ({"objectRef.name": "*"}, 'kn_objectRef_name!=""'),
    ({"requestURI|cased": "a.b*"}, r"kn_requestURI=~`(?s)^(?:a\.b.*)$`"),
    ({"responseStatus.code": 403}, "kn_responseStatus_code=~`(?s)^(?:403)$`"),
    ({"responseStatus.code|gte": 400}, '(kn_responseStatus_code!="" and kn_responseStatus_code >= 400)'),
    ({"verb|re|i": "^g"}, "kn_verb=~`^(?s:.*)(?i-s:^g)(?s:.*)$`"),
    ({"verb": ""}, '(kn_verb!="" and kn_verb=~`(?s)^(?:)$`)'),
    ({"userAgent|cased": "a`é"}, r"kn_userAgent=~`(?s)^(?:a\x{60}\x{e9})$`"),
])  # fmt: skip
def test_what_is_asked_of_loki(detection: Any, stage: str) -> None:
    assert stage in stages(one(detection))


def test_loki_has_no_not_so_it_is_taken_down_to_each_test() -> None:
    query = one({"a": {"verb": ["get", "list"], "level": "Request"}, "b": {"responseStatus.code|lt": 400},
                 "condition": "not a and not b"})  # fmt: skip
    assert "(kn_verb!~`(?is)^(?:get|list)$` or kn_level!~`(?is)^(?:Request)$`)" in stages(query)
    assert '(kn_responseStatus_code="" or kn_responseStatus_code >= 400)' in stages(query)


def test_each_value_of_a_list_is_held_to_the_whole_pattern() -> None:
    query = one({"user.groups|cased": ["a?b*", ""]})
    inside = r"[^\x02\x03]"
    assert rf"kn_all=~`(?s)^(?:.*\x020:(?:a{inside}b{inside}*)\x03.*|.*\x020:(?:)\x03.*)$`" in stages(query)
    # A value with a mark in it would end before its end, so the marks are taken out of it.
    assert r'{{regexReplaceAll "[\x02\x03]" (printf "%v" .) "\x01"}}' in query


def test_a_key_with_dots_is_looked_for_as_one() -> None:
    query = one({"requestObject.spec.containers.resources.limits.nvidia.com/gpu": 1}, under="kubernetes.audit")
    assert "audit.requestObject" not in query and '(index . "kubernetes")' in query
    assert '(index . "nvidia.com/gpu")' in query and '(index . "limits")' in query
    # Kubernetes names the fields of a pod itself, and none of them has a dot.
    assert '(index . "spec.containers")' not in one({"requestObject.spec.containers.image": "x"})
    assert '(index . "requests.cpu")' in one({"requestObject.spec.hard.requests.cpu": "1"})


def test_the_queries_that_come_along_fit_into_loki_2() -> None:
    _, out = queries.report(own(), "loki", window="60m")
    assert all(queries._length(r["expr"]) < 5000 for r in out["kube-noob-audit-rules.yaml"]["groups"][0]["rules"])
    many = {f"requestObject.spec.template.spec.x{i}.y{i}.z{i}.v": "x" for i in range(9)}
    assert queries.report(files(many), "loki")[0]["limits"][-1].endswith("These are longer: rule 0")


def test_patterns_are_joined_only_where_they_say_the_same() -> None:
    a, b = {"verb": "get"}, {"verb": "list"}
    get, not_get = "kn_verb=~`(?is)^(?:get)$`", "kn_verb!~`(?is)^(?:get)$`"
    assert f"({not_get} or {not_get.replace('get', 'list')})" in stages(one({"a": a, "b": b, "condition":
                                                                             "not a or not b"}))  # fmt: skip
    assert "kn_verb!~`(?is)^(?:get|list)$`" in stages(one({"a": a, "b": b, "condition": "not (a or b or a)"}))
    assert get in stages(one({"a": a, "b": b, "condition": "a and b"}))
    gone = one({"a": {"user.groups": None}, "b": {"sourceIPs": None}, "condition": "not a and not b"})
    assert "`(?s)^(?:.*\\x020:.*)$`" in gone and "`(?s)^(?:.*\\x021:.*)$`" in gone


def test_paths_that_are_asked_for_one_thing_have_one_number() -> None:
    a, b = {"requestObject.spec.containers.tty": True}, {"requestObject.spec.initContainers.tty": True}
    query = one({"a": a, "b": b, "condition": "a or b"})
    assert "`(?is)^(?:.*\\x020:(?:true)\\x03.*)$`" in query and "x021:" not in query
    assert query.count('(index . "tty")') == 1  # what is below both is written once
    for detection in ({"a": a, "b": b, "condition": "a and b"}, {"a": a, "b": b, "condition": "(a or b) and not a"},
                      {"a": a, "b": {"requestObject.spec.initContainers.tty": "x"}, "condition": "a or b"}):  # fmt: skip
        assert '{{"\\x02"}}1:' in one(detection)


def test_true_is_not_one() -> None:
    for value in ([1, True], [True, 1]):
        query = one({"requestObject.spec.x": value})
        assert "0:(?:1)" in query and "0:(?:true)" in query


def test_no_word_is_taken_from_what_a_patch_says() -> None:
    # The API server keeps a patch as it was sent, and `\u0063luster-admin` is cluster-admin.
    assert "|~" not in one({"requestObject.roleRef.name": "cluster-admin"})


def test_a_title_is_no_template() -> None:
    held = files({"verb": "get"})
    held[0][1][0].data.update(title="a {{ if", level="{{x}}")
    (r,) = queries.report(held, "loki")[1]["kube-noob-audit-rules.yaml"]["groups"][0]["rules"]
    assert r["annotations"]["summary"] == 'a {{"{{"}} if' and r["labels"]["severity"] == '{{"{{"}}x}}'
    assert r["labels"]["rule"] == "r0"


def test_the_cheap_stages_come_first() -> None:
    query = one({"objectRef.resource": "clusterrolebindings", "requestObject.roleRef.name": "cluster-admin"})
    assert query.startswith('{log_type="audit"} |~ `(?i)clusterrolebindings` | json ')
    order = [query.index(x) for x in ("kn_objectRef_resource=~", "label_format kn_all=", "kn_all=~", '__error__=""',
                                      "| drop kn_all")]  # fmt: skip
    assert order == sorted(order)
    # The API server writes `&` in another way, and a word of a test that may be left out is not in every line.
    assert "|~" not in one({"requestURI|contains": "a&b&c"}) and "|~" not in one({"verb": ["create", "delete"]})


def test_an_event_that_is_kept_inside_something() -> None:
    query = one({"user.extra.example.com/x": "1", "verb": "get"}, under="kubernetes.audit", selector='{a="b"}')
    assert query.startswith('{a="b"} | json kn_verb=`kubernetes.audit.verb`, kn_user=`kubernetes.audit.user.username`')
    assert '(index . "example.com/x")' in query and '(index . "kubernetes")' in query
    assert 'kubernetes.audit.annotations["a.b/c"]' in one({"annotations.a.b/c": "x"}, under="kubernetes.audit")


@pytest.mark.parametrize(("detection", "why"), [
    ({"user.groups|re": "^g"}, "which may be a list"), ({"requestObject.spec.x|gt": 1}, "may be a list"),
    ({"verb|re": "a`"}, "a backtick"), ({"verb|re": r"\Qa"}, "with \\Q"),
    ({"annotations.a\"b": "x"}, "a field by the name"),
    ({"requestObject.metadata.labels.a\"b": "x"}, "a field by the name"),
    ({"requestObject.spec|contains": '"a":true'}, "a piece of JSON"),
    ({"requestObject.spec.x": 0.5}, "a part of a number"),
    ({"requestObject.spec.x": 9007199254740993}, "more than 15 digits"),
    ({"annotations.a\u200bb": "x"}, "a character in"),
    ({"responseStatus.code|gt": 10**400}, "more than 15 digits"),
])  # fmt: skip
def test_what_loki_cannot_be_asked_is_not_written(detection: Any, why: str) -> None:
    assert why in cannot(detection)


def test_the_file_for_the_ruler() -> None:
    report, out = queries.report(own(), "loki", window="10m")
    held = yaml.safe_load(queries.body("x.yaml", out["kube-noob-audit-rules.yaml"]))
    rules = held["groups"][0]["rules"]
    assert len(rules) == 23 and len({r["alert"] for r in rules}) == 23
    for r, q in zip(rules, report["queries"], strict=True):
        assert re.fullmatch(r"[A-Za-z_]\w*", r["alert"])
        assert r["expr"] == f"sum by (kn_user) (count_over_time({q['query']} [10m])) > 0"
        assert r["labels"]["severity"] == q["level"] and r["annotations"]["summary"] == q["title"]


# ------------------------------------------------------------------------------------------------- the answer


def test_a_rule_that_can_never_fire_is_not_written() -> None:
    report, out = queries.report(files({"capabilities": "x"}), "loki")
    assert "can never fire: no audit event has a field capabilities" in report["findings"][0]["title"]
    assert out == {} and queries.exit_code(report) == 1


def test_what_is_not_run_is_not_written_either() -> None:
    report, _ = queries.report(files({"sel": {"verb": "get"}, "condition": "sel | count() > 5"}), "loki")
    assert "a condition that counts" in report["notDetermined"][0]["what"] and report["verdict"] == "not-determined"


def run(capsys: pytest.CaptureFixture[str], *words: str) -> tuple[int, str, str]:
    code = cli.main(["posture", "queries", *words])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_the_command_writes_the_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    to = tmp_path / "out"
    code, out, _ = run(capsys, "--for", "elasticsearch", "--output-dir", str(to))
    assert code == 0 and "23 rules written for Elasticsearch\n" in out and "written into" in out
    assert {p.name for p in to.iterdir()} == {"kube-noob-audit-queries.json", "kube-noob-audit-mapping.json"}
    assert len(json.loads((to / "kube-noob-audit-queries.json").read_text())) == 23
    assert run(capsys, "--for", "elasticsearch", "--output-dir", str(to))[0] == 2  # it is not empty
    code, out, _ = run(capsys, "--for", "loki", "--format", "json")
    assert code == 0 and json.loads(out)["written"] == [] and len(json.loads(out)["queries"]) == 23


def test_the_command_reads_a_mapping(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    held = tmp_path / "mapping.json"
    held.write_text(json.dumps(index(verb={"type": "text"})))
    code, out, _ = run(capsys, "--for", "elasticsearch", "--mapping", str(held))
    assert code == 1 and "HIGH Somebody asks what an account may do can never fire on this index: verb" in out
    held.write_text("{}")
    assert run(capsys, "--for", "elasticsearch", "--mapping", str(held))[0] == 2


@pytest.mark.parametrize("words", [
    ("--for", "loki", "--mapping", "x"), ("--for", "opensearch", "--window", "5m"), ("--for", "loki", "--window", "x"),
    ("--for", "loki", "--window", "30s"), ("--for", "loki", "--selector", "{a=b}"),
    ("--for", "loki", "--selector", '{a!="b"}'), ("--for", "loki", "--selector", '{a=""}'),
    ("--for", "loki", "--selector", '{a=~".*"}'),
    ("--for", "elasticsearch", "--selector", "{a=\"b\"}"), ("--for", "loki", "--selector", "audit"),
    ("--for", "loki", "--under", "a b"), ("--for", "loki", "--selector", '{a="b"} | json {x}'),
])  # fmt: skip
def test_what_the_command_does_not_take(words: tuple[str, ...], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, *words)[0] == 2
