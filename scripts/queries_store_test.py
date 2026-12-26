"""`kube-noob posture queries` (G684) held to a real Loki, a real Elasticsearch and a real OpenSearch.

Each store is given the recorded attacks and the ordinary work, and each query has to find the very events that the rule
finds: for the rules that come with kube-noob, and for every random rule of tests/data/sigma_answers.json that can be
written. The alerts are given to Loki's own ruler, which has to fire every one. In Elasticsearch the queries also run on
an index as it comes about when nobody gives it a mapping, and what they miss there has to be what `--mapping` said.

    python scripts/queries_store_test.py loki grafana/loki:3.5.0
    python scripts/queries_store_test.py elasticsearch IMAGE
    python scripts/queries_store_test.py opensearch IMAGE
"""

from __future__ import annotations

import itertools
import json
import random
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from kube_noob import detections, queries
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
ROOT = Path(__file__).parents[1]
DOCKER = shutil.which("docker") or "docker"
problems: list[str] = []


def call(url: str, body: str | None = None, kind: str = "application/json", method: str = "") -> Any:
    data = body.encode() if body is not None else None
    req = urllib.request.Request(url, data, {"Content-Type": kind}, method=method or None)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
            text = r.read().decode()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{exc.code} from {url[:120]}: {exc.read().decode()[:600]}") from exc
    return json.loads(text) if text.startswith(("{", "[")) else text


def wait(url: str, ready: str = "", seconds: int = 180) -> Any:
    end = time.monotonic() + seconds
    while True:
        try:
            said = call(url)
            if ready in (said if isinstance(said, str) else json.dumps(said)):
                return said
        except (RuntimeError, OSError):
            pass
        if time.monotonic() > end:
            raise RuntimeError(f"{url} was not ready within {seconds} seconds")
        time.sleep(2)


def docker(*words: str) -> str:
    return subprocess.run([DOCKER, *words], check=True, capture_output=True, text=True).stdout.strip()


def recorded() -> list[Obj]:
    return [x for t in detections.recordings()[1] for x in t.lines]


def close() -> list[Obj]:
    """The events that the rules find, each with one of the values that they ask for changed a little, and a command
    that is so long that an index may leave it out."""
    found, _ = detections.rules(own(), detections._Names({}))
    out: list[Obj] = []
    events = recorded()
    for r in found:
        hit = next(e for e in events if r.on(detections._Line(e, whole=True)))
        for path in sorted({str(x[1]) for x in queries._leaves(r.part.tree)} if r.part else ()):
            for turn in (
                lambda v: f"x{v}",
                lambda v: f"{v}x",
                lambda v: f"{v}/x",
                str.upper,
                lambda v: f"\x03{v}",
                lambda v: v + '"\\',
            ):
                new = json.loads(json.dumps(hit))
                if change(new, path.split("."), turn):
                    out.append(new)
    way = next(e for e in events if "serviceaccount%2Ftoken" in e["requestURI"])
    return [*out, {**way, "requestURI": way["requestURI"].replace("command=", f"command={'%20' * 200}", 1)}]


def escaped(event: Obj) -> str:
    """An event with every letter of the object of the request written as a number, as whoever sends a patch may."""

    def low(v: Any) -> str:
        if isinstance(v, dict):
            return "{" + ",".join(f"{low(k)}:{low(x)}" for k, x in v.items()) + "}"
        if isinstance(v, list):
            return "[" + ",".join(map(low, v)) + "]"
        if not isinstance(v, str):
            return json.dumps(v)
        return (
            '"' + "".join(f"\\u{ord(c):04x}" if c.isalpha() and c.isascii() else json.dumps(c)[1:-1] for c in v) + '"'
        )

    return "{" + ",".join(f"{json.dumps(k)}:{low(v) if k == 'requestObject' else json.dumps(v)}"
                          for k, v in event.items()) + "}"  # fmt: skip


def change(at: Any, steps: list[str], turn: Any) -> bool:
    """Changes each text at a path, through lists and through keys with dots in them."""
    if isinstance(at, list):
        return True in [change(x, steps, turn) for x in at]  # every one, and not only the first
    if not isinstance(at, dict):
        return False
    done = False
    for i in range(1, len(steps) + 1):
        key = ".".join(steps[:i])
        here = at.get(key)
        if here is not None and i < len(steps):
            done = change(here, steps[i:], turn) or done
        elif isinstance(here, str):
            at[key], done = turn(here), True
        elif isinstance(here, list) and here and all(isinstance(x, str) for x in here):
            at[key], done = [turn(x) for x in here], True
    return done


def without_empty(event: Obj) -> Obj:
    """An event without the empty texts of its own fields, which Loki cannot tell from fields that are not there."""
    return {k: without_empty(v) if isinstance(v, dict) and k not in ("requestObject", "responseObject") else v
            for k, v in event.items() if v != ""}  # fmt: skip


def random_rules() -> tuple[list[Obj], list[tuple[str, Any]]]:
    held = json.loads((ROOT / "tests" / "data" / "sigma_answers.json").read_text(encoding="utf-8"))
    source = {"product": "kubernetes", "service": "audit"}
    docs = "\n---\n".join(json.dumps({"title": f"random {i}", "id": f"r{i}", "logsource": source, "detection": d})
                          for i, (d, _) in enumerate(held["rules"]))  # fmt: skip
    return held["events"], [("random.yml", load_documents(docs))]


def mixed() -> list[tuple[str, Any]]:
    """Rules of two to four tests on what stands in the recorded events, joined in every way: the same field twice,
    lists and values in objects, turned round and not."""
    rng = random.Random(684)  # noqa: S311
    held: dict[str, set[str]] = {}

    def walk(v: Any, path: str) -> None:
        for x in v if isinstance(v, list) else [v]:
            if isinstance(x, dict):
                for k, y in x.items():
                    walk(y, f"{path}.{k}" if path else k)
            elif isinstance(x, str) and 0 < len(x) < 80 and x.isprintable() and '"' not in x and "\\" not in x:
                held.setdefault(path, set()).add(x)

    for e in recorded()[::7]:
        walk({k: v for k, v in e.items() if k not in ("responseObject", *queries._TIMES, "stageTimestamp")}, "")
    paths = sorted(p for p in held if "managedFields" not in p and p.isascii() and '"' not in p)
    often = ["verb", "objectRef.resource", "user.groups", "userAgent", "requestObject.kind", "objectRef.namespace"]
    source = {"product": "kubernetes", "service": "audit"}
    docs = []
    for i in range(300):
        tests: Obj = {}
        for name in "abcd"[: rng.randint(2, 4)]:
            path = rng.choice(often if rng.random() < 0.7 else paths)
            values = rng.sample(sorted(held[path]), min(len(held[path]), rng.randint(1, 3)))
            how = rng.choice(["", "", "|cased", "|startswith"])
            tests[name] = {path: [v[: rng.randint(1, len(v))] for v in values] if "start" in how else values}
            tests[name] = {f"{path}{how}": tests[name][path]}
            if rng.random() < 0.1 and not path.startswith("requestObject"):
                tests[name] = {path: None}
        words = [rng.choice(["", "not "]) + n for n in tests]
        joined = "".join(itertools.chain(*zip(words, [*(rng.choice([" and ", " or "]) for _ in words[1:]), ""],
                                              strict=True)))  # fmt: skip
        tests["condition"] = joined if rng.random() < 0.6 else f"not ({joined})"
        docs.append({"title": f"mixed {i}", "id": f"m{i}", "logsource": source, "detection": tests})
    return [("mixed.yml", load_documents("\n---\n".join(map(json.dumps, docs))))]


def own() -> list[tuple[str, Any]]:
    return [("rules.yml", load_documents(detections.own_rules()))]


def expected(files: list[tuple[str, Any]], events: Iterable[Obj]) -> dict[str, set[int]]:
    lines = [detections._Line(e, whole=True) for e in events]
    found, _ = detections.rules(files, detections._Names({}))
    return {r.name: {i for i, x in enumerate(lines) if r.on(x)} for r in found if r.part}


def compare(what: str, name: str, want: set[int], got: set[int]) -> bool:
    if want != got:
        problems.append(f"{what}: {name}: the rule finds {len(want)} and the store {len(got)}; missed "
                        f"{sorted(want - got)[:5]}, too many {sorted(got - want)[:5]}")  # fmt: skip
    return want == got


# ------------------------------------------------------------------------------------------------- Loki


def loki(image: str) -> None:
    base, now = "http://127.0.0.1:3100", time.time_ns() - 60 * 10**9
    with tempfile.TemporaryDirectory() as tmp:
        report, files = queries.report(own(), "loki", window="1h")
        folder = Path(tmp) / "fake"
        folder.mkdir()
        (folder / "rules.yaml").write_text(queries.body("rules.yaml", files["kube-noob-audit-rules.yaml"]))
        Path(tmp).chmod(0o755)
        docker("run", "-d", "--name", "store", "-p", "3100:3100", "-v", f"{tmp}:/loki/rules:ro", image,
               "-config.file=/etc/loki/local-config.yaml")  # fmt: skip
        wait(f"{base}/ready", "ready")
        sets = {"audit": (own(), recorded(), report)}
        for name, events in (("close", close()), ("escaped", [x for x in recorded() if "requestObject" in x])):
            sets[name] = (own(), events, queries.report(own(), "loki", selector=f'{{log_type="{name}"}}')[0])
        said, _ = queries.report(own(), "loki", under="kubernetes.audit", selector='{log_type="under"}')
        sets["under"] = (own(), recorded(), said)
        sets["mixed"] = (mixed(), recorded(), queries.report(mixed(), "loki")[0])
        events, files_ = random_rules()
        sets["random"] = (files_, events, queries.report(files_, "loki", selector='{log_type="random"}')[0])
        for name, (_, lines, _) in sets.items():
            if name == "mixed":  # asked of the same events
                continue
            for i in range(0, len(lines), 200):
                values = [[str(now + i + n), escaped(x) if name == "escaped" else
                           json.dumps({"kubernetes": {"audit": x}}) if name == "under" else
                           json.dumps(x, separators=(",", ":"), ensure_ascii=False)]
                          for n, x in enumerate(lines[i : i + 200])]  # fmt: skip
                time.sleep(0.3)  # Loki takes four megabytes a second
                call(f"{base}/loki/api/v1/push",
                     json.dumps({"streams": [{"stream": {"log_type": name}, "values": values}]}))  # fmt: skip
        time.sleep(3)
        for name, (rules, lines, said) in sets.items():
            want = expected(rules, map(without_empty, lines))
            same = 0
            if ":2." in image and (long := [q for q in said["queries"] if queries._length(q["query"]) > 5120]):
                print(f"{name}: Loki 2 takes no query as long as {[q['title'] for q in long]}, as the limits say")
                said["queries"] = [q for q in said["queries"] if q not in long]
                if name != "under":
                    problems.append(f"{name}: a query is too long")
            for q in said["queries"]:
                args = urllib.parse.urlencode({"query": q["query"], "start": now - 1, "end": now + len(lines) + 1,
                                               "limit": 5000})  # fmt: skip
                try:
                    data = call(f"{base}/loki/api/v1/query_range?{args}")["data"]["result"]
                except RuntimeError as exc:
                    problems.append(f"{name}: {q['title']}: {exc}: {q['query'][:1500]}")
                    continue
                got = {int(ts) - now for s in data for ts, *_ in s["values"]}
                same += compare(name, f"{q['title']}: {q['query'][:900]}", want[q["rule"]], got)
            print(f"{name}: {same} of {len(said['queries'])} queries find what the rule finds, over {len(lines)} "
                  f"events; not written: {len(said['notDetermined'])}")  # fmt: skip
        names = {r["alert"] for g in files["kube-noob-audit-rules.yaml"]["groups"] for r in g["rules"]}
        end, firing = time.monotonic() + 200, set[str]()
        while firing != names and time.monotonic() < end:
            time.sleep(5)
            alerts = call(f"{base}/prometheus/api/v1/alerts")["data"]["alerts"]
            firing = {a["labels"]["alertname"] for a in alerts if a["state"] == "firing"}
        print(f"the ruler of Loki fires {len(firing)} of {len(names)} alerts")
        if firing != names:
            groups = call(f"{base}/prometheus/api/v1/rules")["data"]["groups"]
            errors = [r.get("lastError") for g in groups for r in g["rules"] if r.get("lastError")]
            problems.append(f"alerts that do not fire: {sorted(names - firing)}; {errors[:3]}")


# ------------------------------------------------------------------------------------------------- Elasticsearch


def fill(base: str, index: str, events: list[Obj], mapping: Obj | None, wrap: str = "") -> set[int]:
    """Puts events into a new index, and says which it took."""
    call(f"{base}/{index}", json.dumps(mapping or {}), method="PUT")
    took: set[int] = set()
    for i in range(0, len(events), 200):
        lines = []
        for n, x in enumerate(events[i : i + 200]):
            whole: Obj = x
            for part in reversed(wrap.split(".") if wrap else []):
                whole = {part: whole}
            lines += [json.dumps({"index": {"_id": str(i + n)}}), json.dumps(whole)]
        said = call(f"{base}/{index}/_bulk", "\n".join(lines) + "\n", "application/x-ndjson")
        took |= {int(x["index"]["_id"]) for x in said["items"] if x["index"]["status"] < 300}
        if bad := [x["index"]["error"] for x in said["items"] if x["index"]["status"] >= 300]:
            print(f"  {index} refuses {len(bad)} events: {json.dumps(bad[0])[:300]}")
    call(f"{base}/{index}/_refresh", "")
    return took


def ask(base: str, index: str, query: Any) -> set[int]:
    said = call(f"{base}/{index}/_search", json.dumps({"query": query, "size": 10000, "_source": False}))
    return {int(x["_id"]) for x in said["hits"]["hits"]}


def run(base: str, index: str, files: list[tuple[str, Any]], events: list[Obj], took: set[int], said: Obj,
        may_miss: set[str] = frozenset()) -> None:  # type: ignore[assignment]  # fmt: skip
    want = expected(files, events)
    same = missed = 0
    for q in said["queries"]:
        try:
            got = ask(base, index, q["query"])
        except RuntimeError as exc:
            problems.append(f"{index}: {q['title']}: {exc}")
            continue
        wanted = want[q["rule"]] & took
        if got < wanted and q["rule"] in may_miss:
            missed += 1
        else:
            same += compare(index, f"{q['title']}: {json.dumps(q['query'])[:900]}", wanted, got)
    print(f"{index}: {same} of {len(said['queries'])} queries find what the rule finds, over {len(took)} events; "
          f"{missed} miss some as --mapping says; not written: {len(said['notDetermined'])}")  # fmt: skip


def hostile(event: Obj) -> dict[str, str]:
    """Events that whoever sends a patch can have written, each with something that an index may refuse."""
    out = {}
    deep: Any = "x"
    for _ in range(60):
        deep = {"a": deep}
    for name, held in {
        "a number for a text": {"roleRef": {"name": 7}}, "an object for a text": {"roleRef": {"name": {"a": 1}}},
        "two labels with one beginning": {"metadata": {"labels": {"app": "x", "app.kubernetes.io/name": "x"}}},
        "a text for true": {"spec": {"containers": [{"securityContext": {"privileged": "no"}}]}},
        "a long text": {"roleRef": {"name": "x" * 40000}}, "a deep object": deep,
        "a very deep object": json.loads('{"a":' * 1100 + "1" + "}" * 1100), "a key of zero": {"a\0b": 1},
        "a long name": {"x" * 33000: 1}, "a list for the object": [{"op": "add", "path": "/a", "value": {"b": 1}}],
        "a long address": None,
    }.items():  # fmt: skip
        out[name] = json.dumps({**event, "requestObject": held} if held else
                               {**event, "requestURI": f"{event['requestURI']}?x={'y' * 40000}"})  # fmt: skip
    out["a key twice"] = json.dumps({**event, "requestObject": {"a": 1, "b": 2}}).replace('"b": 2', '"a": 2')
    return out


def lone(base: str, index: str, text: str) -> str:
    """What an index says of one event: nothing, or why it is refused."""
    try:
        call(f"{base}/{index}/_doc", text)
    except RuntimeError as exc:
        return str(exc)
    return ""


def elastic(image: str, store: str) -> None:
    base = "http://127.0.0.1:9200"
    if store == "opensearch":
        settings = {"DISABLE_SECURITY_PLUGIN": "true", "DISABLE_INSTALL_DEMO_CONFIG": "true",
                    "OPENSEARCH_JAVA_OPTS": "-Xms1g -Xmx1g"}  # fmt: skip
    else:
        settings = {"xpack.security.enabled": "false", "ES_JAVA_OPTS": "-Xms1g -Xmx1g"}
    given = [x for k, v in {"discovery.type": "single-node", **settings}.items() for x in ("-e", f"{k}={v}")]
    docker("run", "-d", "--name", "store", "-p", "9200:9200", *given, image)
    wait(f"{base}/_cluster/health?wait_for_status=yellow", "cluster_name")
    version = call(base)["version"]
    print(version.get("distribution", "elasticsearch"), version["number"])
    events = [*recorded(), *close()]
    rules, files = own(), queries.report(own(), store)
    took = fill(base, "offered", events, files[1]["kube-noob-audit-mapping.json"])
    if len(took) != len(events):
        problems.append(f"the mapping that is offered takes {len(took)} of {len(events)} events")
    run(base, "offered", rules, events, took, files[0])
    patch = next(e for e in events if e["verb"] == "patch" and "requestObject" in e)
    for what, event in hostile(patch).items():
        why = lone(base, "offered", event)
        print(f"  {what}: {'refused: ' + why[:300] if why else 'taken'}")
        known = {"a key twice", "a very deep object", "a key of zero", "a long name"}
        if why and what not in known | ({"an object for a text"} if store == "opensearch" else set()):
            problems.append(f"the mapping that is offered refuses {what}")

    # In another place, as the shippers of some products have it.
    said, out = queries.report(rules, store, under="kubernetes.audit")
    took = fill(base, "under", events, out["kube-noob-audit-mapping.json"], "kubernetes.audit")
    run(base, "under", rules, events, took, said)

    # The objects as one flat field each, and the event itself as ordinary texts.
    flat = "flat_object" if store == "opensearch" else "flattened"
    keyword = {"type": "keyword"}
    names = {"dynamic_templates": [{"s": {"match_mapping_type": "string", "mapping": keyword}}],
             "properties": {"requestObject": {"type": flat}, "responseObject": {"type": flat}}}  # fmt: skip
    took = fill(base, "flat", events, {"mappings": names})
    held = call(f"{base}/flat/_mapping")
    run(base, "flat", rules, events, took, queries.report(rules, store, held=held)[0])

    # No mapping at all.
    took = fill(base, "nobody", events, {"settings": {"index.mapping.total_fields.limit": 20000}})
    held = call(f"{base}/nobody/_mapping")
    said = queries.report(rules, store, held=held)[0]
    for f in said["findings"]:
        print(f"  {f['severity']}: {f['title']}")
    for x in said["notDetermined"]:
        print(f"  not determined: {x['what']}")
    long = {f["objects"][0] for f in said["findings"] if f["id"] == "long-values"}
    asks = {r.name: {str(x[1]) for x in queries._leaves(queries._simple(r.part.tree))}
            for r in detections.rules(rules, detections._Names({}))[0] if r.part}  # fmt: skip
    run(base, "nobody", rules, events, took, said, {n for n, fields in asks.items() if fields & long})

    # Rules that join the same few fields in every way.
    said, out = queries.report(mixed(), store)
    took = fill(base, "mixed", events, out["kube-noob-audit-mapping.json"])
    run(base, "mixed", mixed(), events, took, said)

    events, files_ = random_rules()
    said, out = queries.report(files_, store)
    took = fill(base, "random", events, out["kube-noob-audit-mapping.json"])
    run(base, "random", files_, events, took, said)


if __name__ == "__main__":
    kind, image = sys.argv[1:]
    try:
        loki(image) if kind == "loki" else elastic(image, kind)
    finally:
        subprocess.run([DOCKER, "logs", "--tail", "25", "store"], check=False)
    print(docker("image", "inspect", "--format", "{{index .RepoDigests 0}}", image))
    for x in problems[:25]:
        print("WRONG", x)
    print("wrong:", len(problems))
    sys.exit(1 if problems else 0)
