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
    assert report["queries"] == [] and queries.exit_code(report) == 5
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
    asked = queries.report(own(), "elastic")[0]
    assert asked["verdict"] == "ok" and len(asked["queries"]) == len(rules) == 23
    for r, q in zip(rules, asked["queries"], strict=True):
        want = [bool(r.on(detections._Line(e, whole=True))) for e in events]
        assert [found(q["query"], e) for e in events] == want and any(want), r.title


def test_random_rules_are_the_same_or_are_not_written() -> None:
    held = json.loads((ROOT / "tests" / "data" / "sigma_answers.json").read_text(encoding="utf-8"))
    report, _ = queries.report(files(*(d for d, _ in held["rules"])), "elastic")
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
    ({"requestObject.spec.hostPID": True}, {"term": {"requestObject.spec.hostPID": {"value": True}}}),
])  # fmt: skip
def test_what_is_asked_of_elasticsearch(detection: Any, query: Any) -> None:
    assert one(detection, "elastic") == query


@pytest.mark.parametrize(("detection", "why"), [
    ({"verb|re": "^g"}, "a regular expression"), ({"sourceIPs|cidr": "10.0.0.0/8"}, "a network"),
    (["word"], "a search word without a field"), ({"verb|fieldref": "level"}, "held to another field"),
    ({"user|contains": "x"}, "user holds other fields"), ({"verb": 7}, "is a text, and is asked for 7"),
    ({"responseStatus.code": "4*"}, "is a number to the index"), ({"verb": "gét"}, "letters outside ASCII"),
    ({"requestReceivedTimestamp|startswith": "2026"}, "is a time to the index"),
    ({"verb|gt": 7}, "more or less than something"),
])  # fmt: skip
def test_what_elasticsearch_cannot_be_asked_is_not_written(detection: Any, why: str) -> None:
    assert why in cannot(detection, "elastic")


def test_the_mapping_has_the_fields_that_are_asked_for() -> None:
    _, out = queries.report(files({"requestURI|contains": "x", "responseStatus.code": 403, "verb": "get",
                                   "requestObject.spec.hostPID": True, "user.groups": "a"}),
                            "elastic", under="kubernetes.audit")  # fmt: skip
    top = out["kube-noob-audit-mapping.json"]["mappings"]
    assert top["dynamic"] is False  # an event has more fields than an index takes
    event = top["properties"]["kubernetes"]["properties"]["audit"]["properties"]
    assert event == {
        "requestObject": {"properties": {"spec": {"properties": {"hostPID": {"type": "boolean"}}}}},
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
    ({"requestObject.kind|endswith": "x"}, {"requestObject": {"type": "flattened"}}, "is flattened"),
])  # fmt: skip
def test_an_index_that_hides_a_field(detection: Any, fields: Any, why: str) -> None:
    report, _ = queries.report(files(detection), "elastic", held=index(**fields))
    (f,) = report["findings"]
    assert why in f["title"] and "can never fire on this index" in f["title"] and f["severity"] == "high"
    assert queries.exit_code(report) == 1
    again, _ = queries.report(files(detection), "elastic", held=index(**fields), accepted=[f["acceptAs"]])
    assert again["verdict"] == "ok"


def test_a_part_that_is_hidden_is_less_than_a_rule_that_is() -> None:
    either = {"a": {"verb": "get"}, "b": {"level": "Request"}, "condition": "a or b"}
    but = {"a": {"verb": "get"}, "b": {"level": "Request"}, "condition": "a and not b"}
    for detection in (either, but):
        report, _ = queries.report(files(detection), "elastic", held=index(verb=KEYWORD))
        (f,) = report["findings"]
        assert f["severity"] == "medium" and "does not see all that it asks for: level" in f["title"]


def test_the_name_that_holds_whole_values_is_taken() -> None:
    text = {"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 256}}}
    held = {**index(requestURI=text), "audit-2": {"mappings": {"properties": {"requestURI": {"type": "wildcard"}}}}}
    report, _ = queries.report(files({"requestURI|cased|contains": "x"}), "elastic", held=held)
    asked = [{"wildcard": {name: {"value": "*x*"}}} for name in ("requestURI.raw", "requestURI")]
    assert report["queries"][0]["query"] == {"bool": {"should": asked, "minimum_should_match": 1}}
    (f,) = report["findings"]
    assert f["id"] == "long-values" and "a requestURI longer than 256 characters is not in the index" in f["title"]


def test_an_alias_is_followed_and_a_ring_of_them_ends() -> None:
    fields = {"verb": {"type": "alias", "path": "action"}, "action": KEYWORD}
    assert queries.report(files({"verb": "get"}), "elastic", held=index(**fields))[0]["verdict"] == "ok"
    ring = {"verb": {"type": "alias", "path": "verb"}}
    assert queries.report(files({"verb": "get"}), "elastic", held=index(**ring))[0]["verdict"] == "at-risk"


def test_a_field_that_the_index_has_not_seen_is_not_known() -> None:
    held = {"audit": {"mappings": {"properties": {"level": KEYWORD}}}}
    report, _ = queries.report(files({"verb": "get"}), "elastic", held=held)
    assert report["findings"] == [] and "has not seen verb yet" in report["notDetermined"][0]["what"]
    assert queries.exit_code(report) == 5


def test_the_types_of_an_index_are_asked_as_they_are() -> None:
    held = index(requestObject={"properties": {"a": {"type": "boolean"}, "b": {"type": "long"}, "c": {"type": "ip"}}})
    ask = {"requestObject.a": "true", "requestObject.b": "80", "requestObject.c": "10.0.0.1"}
    assert one(ask, "elastic", held=held) == {"bool": {"filter": [
        {"term": {"requestObject.a": {"value": True}}}, {"term": {"requestObject.b": {"value": 80}}},
        {"term": {"requestObject.c": {"value": "10.0.0.1"}}}]}}  # fmt: skip
    for path, value, why in (("a", "yes", "true or false"), ("b", "8*", "a number"), ("c", "10.*", "an address")):
        assert why in cannot({f"requestObject.{path}": value}, "elastic", held=held)


@pytest.mark.parametrize("held", [[], {}, {"a": {"settings": {}}}, {"a": 7}])
def test_what_is_no_mapping_is_refused(held: Any) -> None:
    with pytest.raises(ConfigError, match="no mapping in it"):
        queries.report(own(), "elastic", held=held)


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
    ({"verb|re|i": "^g"}, "kn_verb=~`^(?s:.*)(?i:^g)(?s:.*)$`"),
    ({"verb": ""}, '(kn_verb!="" and kn_verb=~`(?s)^(?:)$`)'),
    ({"userAgent|cased": "a`\n"}, r"kn_userAgent=~`(?s)^(?:a\x{60}\x{a})$`"),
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
    assert rf"kn_user_groups=~`(?s)^(?:.*\x02(?:a{inside}b{inside}*)\x03.*|.*\x02(?:)\x03.*)$`" in stages(query)
    # A value with a mark in it would end before its end, so the marks are taken out of it.
    assert r'{{regexReplaceAll "[\x02\x03]" . "\x01"}}' in query


def test_the_cheap_stages_come_first() -> None:
    query = one({"objectRef.resource": "clusterrolebindings", "requestObject.roleRef.name": "cluster-admin"})
    assert query.startswith('{log_type="audit"} |~ `(?i)clusterrolebindings` | json ')
    order = [query.index(x) for x in ("kn_objectRef_resource=~", "json kn_o0=`requestObject`", "label_format",
                                      "kn_requestObject_roleRef_name=~", '__error__=""', "| drop kn_o0")]  # fmt: skip
    assert order == sorted(order)
    # The API server writes `&` in another way, and a word of a test that may be left out is not in every line.
    assert "|~" not in one({"requestURI|contains": "a&b&c"}) and "|~" not in one({"verb": ["create", "delete"]})


def test_an_event_that_is_kept_inside_something() -> None:
    query = one({"user.extra.example.com/x": "1", "verb": "get"}, under="kubernetes.audit", selector='{a="b"}')
    assert query.startswith('{a="b"} | json kn_verb=`kubernetes.audit.verb`, kn_user=`kubernetes.audit.user.username`')
    assert 'kubernetes.audit.user.extra["example.com/x"]' in query


@pytest.mark.parametrize(("detection", "why"), [
    ({"user.groups|re": "^g"}, "which may be a list"), ({"requestObject.spec.x|gt": 1}, "may be a list"),
    ({"verb|re": "a`"}, "a backtick"), ({"annotations.a\"b": "x"}, "a field by the name"),
    ({"requestObject.metadata.labels.a\"b": "x"}, "a field by the name"),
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
    code, out, _ = run(capsys, "--for", "elastic", "--output-dir", str(to))
    assert code == 0 and "23 rules written for Elasticsearch and OpenSearch" in out and "written into" in out
    assert {p.name for p in to.iterdir()} == {"kube-noob-audit-queries.json", "kube-noob-audit-mapping.json"}
    assert len(json.loads((to / "kube-noob-audit-queries.json").read_text())) == 23
    assert run(capsys, "--for", "elastic", "--output-dir", str(to))[0] == 2  # it is not empty
    code, out, _ = run(capsys, "--for", "loki", "--format", "json")
    assert code == 0 and json.loads(out)["written"] == [] and len(json.loads(out)["queries"]) == 23


def test_the_command_reads_a_mapping(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    held = tmp_path / "mapping.json"
    held.write_text(json.dumps(index(verb={"type": "text"})))
    code, out, _ = run(capsys, "--for", "elastic", "--mapping", str(held))
    assert code == 1 and "HIGH Somebody asks what an account may do can never fire on this index: verb" in out
    held.write_text("{}")
    assert run(capsys, "--for", "elastic", "--mapping", str(held))[0] == 2


@pytest.mark.parametrize("words", [
    ("--for", "loki", "--mapping", "x"), ("--for", "elastic", "--window", "5m"), ("--for", "loki", "--window", "soon"),
    ("--for", "elastic", "--selector", "{a=\"b\"}"), ("--for", "loki", "--selector", "audit"),
    ("--for", "loki", "--under", "a b"), ("--for", "loki", "--selector", '{a="b"} | json {x}'),
])  # fmt: skip
def test_what_the_command_does_not_take(words: tuple[str, ...], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, *words)[0] == 2
