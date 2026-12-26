#!/usr/bin/env python3
"""Hold `kube_noob.kyverno_vars` to Kyverno's own JMESPath and its own variable substitution (G658).

Made-up expressions over made-up JSON are worked out twice: by `kyverno_vars.evaluate` and `substitute`, and by
Kyverno 1.19.2's own code. The two answers must be the same value of the same Go type, or the same kind of error.
Where `kyverno_vars` says `NotFollowed` nothing is compared, and that is counted, never taken for agreement.

Two oracles:
- `--oracle BINARY`: a Go program of Kyverno's unmodified `pkg/engine/jmespath` and `pkg/engine/variables` behind
  JSON lines. `--print-oracle-source` prints its `main.go`; build it in a GOPATH that holds Kyverno 1.19.2 and
  `github.com/kyverno/go-jmespath` at 95e59c1. It answers tens of thousands of cases in seconds.
- `--kyverno BINARY`: the released command line, `kyverno jp query`, one process per expression (slow; a sample).

Exit 1 when an answer differs, when nothing was compared, or when fewer than `--min-decided` of the cases were
really decided (the rest being not followed). `--record FILE` writes cases with Kyverno's answers for the tests.

Usage:
  python scripts/kyverno_vars_oracle.py --oracle /tmp/gen/jporacle --cases 40000 [--seed 1] [--record FILE]
  python scripts/kyverno_vars_oracle.py --kyverno kyverno --cases 300
"""

from __future__ import annotations

import argparse
import json
import math
import random
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from kube_noob import kyverno_vars as kv

GO_SOURCE = r"""
// Kyverno 1.19.2's own JMESPath (pkg/engine/jmespath over go-jmespath 95e59c1) and variables.SubstituteAll.
//   {"q": "<expression>", "d": <data>}                -> one JMESPath search
//   {"c": <conditions>, "d": <context>}              -> EvaluateConditionsWithContext, true or false
//   {"s": <document>, "d": <context>, "el": "<list>", "i": 0} -> the document for one element of a foreach,
//       the element put into the context as the generate controller does it
//   "k": true reads the data as Kubernetes decodes an object: whole numbers are int64
//   {"s": <document>, "d": <context>, "op": "DELETE"} -> SubstituteAll of the document
// Prints {"ok":true,"t":"<Go type>","v":<value>} or {"ok":false,"e":"..."}; "nf" for go-jmespath's NotFoundError.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/go-logr/logr"
	gojmespath "github.com/kyverno/go-jmespath"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	"github.com/kyverno/kyverno/pkg/engine/jmespath"
	"github.com/kyverno/kyverno/pkg/engine/jsonutils"
	"github.com/kyverno/kyverno/pkg/engine/variables"
	kjson "k8s.io/apimachinery/pkg/util/json"
)

type in struct {
	Q  *string         `json:"q"`
	S  json.RawMessage `json:"s"`
	C  json.RawMessage `json:"c"`
	D  json.RawMessage `json:"d"`
	Op string          `json:"op"`
	K  bool            `json:"k"`
	El *string         `json:"el"`
	I  int             `json:"i"`
}

type ctx struct {
	jp        jmespath.Interface
	jsonRaw   interface{}
	operation string
}

func (c *ctx) Query(query string) (interface{}, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("invalid query (nil)")
	}
	queryPath, err := c.jp.Query(query)
	if err != nil {
		return nil, fmt.Errorf("incorrect query %s: %v", query, err)
	}
	result, err := queryPath.Search(c.jsonRaw)
	if err != nil {
		return nil, fmt.Errorf("JMESPath query failed: %w", err)
	}
	return result, nil
}
func (c *ctx) QueryOperation() string                   { return c.operation }
func (c *ctx) HasChanged(jmespath string) (bool, error) { return false, fmt.Errorf("not used") }

func emit(w *bufio.Writer, v interface{}, err error) {
	out := map[string]interface{}{}
	if err != nil {
		out["ok"] = false
		out["e"] = err.Error()
		if _, ok := err.(gojmespath.NotFoundError); ok {
			out["nf"] = true
		}
	} else {
		out["ok"] = true
		out["t"] = fmt.Sprintf("%T", v)
		out["v"] = v
	}
	b, merr := json.Marshal(out)
	if merr != nil {
		t := fmt.Sprintf("%T", v)
		b, _ = json.Marshal(map[string]interface{}{"ok": true, "t": t, "unmarshalable": merr.Error()})
	}
	w.Write(b)
	w.WriteByte('\n')
}

// ConditionsWrapper.UnmarshalJSON (api/kyverno/v1) then utils.TransformConditions
func conditions(data json.RawMessage) (interface{}, error) {
	if string(data) == "null" {
		return kyvernov1.AnyAllConditions{}, nil
	}
	var old []kyvernov1.Condition
	if err := json.Unmarshal(data, &old); err == nil {
		return old, nil
	}
	var anyAll kyvernov1.AnyAllConditions
	if err := json.Unmarshal(data, &anyAll); err == nil {
		return anyAll, nil
	}
	return nil, fmt.Errorf("failed to unmarshal Conditions")
}

func run(jp jmespath.Interface, w *bufio.Writer, line []byte) {
	var i in
	if err := json.Unmarshal(line, &i); err != nil {
		emit(w, nil, fmt.Errorf("bad input: %v", err))
		return
	}
	var data interface{}
	if len(i.D) > 0 {
		var err error
		if i.K {
			err = kjson.Unmarshal(i.D, &data)
		} else {
			err = json.Unmarshal(i.D, &data)
		}
		if err != nil {
			emit(w, nil, fmt.Errorf("bad input: %v", err))
			return
		}
	}
	if i.Q != nil {
		q, err := jp.Query(*i.Q)
		if err != nil {
			emit(w, nil, fmt.Errorf("SYNTAX %v", err))
			return
		}
		v, err := q.Search(data)
		emit(w, v, err)
		return
	}
	if len(i.C) > 0 {
		c := &ctx{jp: jp, jsonRaw: data, operation: i.Op}
		typed, err := conditions(i.C)
		if err != nil {
			emit(w, nil, fmt.Errorf("SHAPE %v", err))
			return
		}
		ok, _, err := variables.EvaluateConditionsWithContext(logr.Discard(), c, typed, "preconditions")
		if err != nil {
			emit(w, nil, err)
			return
		}
		emit(w, ok, nil)
		return
	}
	if i.El != nil {
		// One element of a foreach, put into the context as the generate controller does it:
		// EvaluateList and AddElementToContext of pkg/engine/utils/foreach.go, context.AddElement.
		c := &ctx{jp: jp, jsonRaw: data, operation: i.Op}
		found, err := c.Query(*i.El)
		if err != nil {
			emit(w, nil, fmt.Errorf("LIST %v", err))
			return
		}
		var list []interface{}
		if m, ok := found.([]map[string]interface{}); ok {
			for _, e := range m {
				list = append(list, e)
			}
		} else if l, ok := found.([]interface{}); ok {
			list = l
		} else {
			list = []interface{}{found}
		}
		root, isMap := data.(map[string]interface{})
		if i.I >= len(list) || list[i.I] == nil || !isMap {
			emit(w, nil, fmt.Errorf("NOELEMENT"))
			return
		}
		element, err := jsonutils.DocumentToUntyped(list[i.I])
		if err != nil {
			emit(w, nil, err)
			return
		}
		root["element"] = element
		root["element0"] = element
		root["elementIndex"] = int64(i.I)
		root["elementIndex0"] = int64(i.I)
	}
	var doc interface{}
	if err := json.Unmarshal(i.S, &doc); err != nil {
		emit(w, nil, fmt.Errorf("bad input: %v", err))
		return
	}
	c := &ctx{jp: jp, jsonRaw: data, operation: i.Op}
	v, err := variables.SubstituteAll(logr.Discard(), c, doc)
	emit(w, v, err)
}

func main() {
	jp := jmespath.New(nil)
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for sc.Scan() {
		func() {
			defer func() {
				if r := recover(); r != nil {
					b, _ := json.Marshal(map[string]interface{}{"ok": false, "panic": fmt.Sprint(r)})
					w.Write(b)
					w.WriteByte('\n')
				}
			}()
			run(jp, w, sc.Bytes())
		}()
		w.Flush()
	}
}
"""

KEYS = ["a", "b", "c", "name", "labels", "spec", "items", "x-y", "k8s.io/x", "n"]
TEXTS = ["", "a", "b", "abc", "Abc", "a-b", "1", "5", "-3", "1.5", "true", "false", "null", "1h", "30s", "1h30m",
         "500ms", "100Mi", "1e3", " x ", "a/b/../c", "x<y>&z", 'q"uote', "back\\slash", "{{a}}", "{{ b }}", "\\{{a}}",
         "2023-01-01T00:00:00Z", "2024-02-29T23:59:59+02:00", "2023-06-15T12:30:00.25Z", "YWJj", "aGk=", "héllo",
         "日本", "a,b,c", "a=b", "[1,2]", '{"a":1}', "line\nbreak", "tab\there", "*", "a*", "?b", "$(x)", "0x10",
         "Inf", "1_000", "3m", "0", "foo.bar", "A", "é"]  # fmt: skip
NUMBERS = [0, 1, 2, 3, -1, 5, 10, 1.5, -2.5, 0.1, 1e21, 1e-7, 123456789012345678, 2.5, 100, 0.5, 16777217, -0.0, 7]
FUNCS: dict[str, list[str]] = {
    "length": ["sao"], "starts_with": ["s", "s"], "ends_with": ["s", "s"], "abs": ["n"], "avg": ["A"], "ceil": ["n"],
    "floor": ["n"], "contains": ["as", "*"], "map": ["&", "a"], "max": ["A"], "min": ["A"], "max_by": ["a", "&"],
    "min_by": ["a", "&"], "merge": ["o", "o"], "type": ["*"], "keys": ["o"], "values": ["o"], "sort": ["A"],
    "sort_by": ["a", "&"], "join": ["s", "A"], "reverse": ["as"], "to_array": ["*"], "to_string": ["*"],
    "to_number": ["*"], "not_null": ["*", "*"], "compare": ["s", "s"], "equal_fold": ["s", "s"],
    "replace": ["s", "s", "s", "n"], "replace_all": ["s", "s", "s"], "to_upper": ["s"], "to_lower": ["s"],
    "trim": ["s", "s"], "trim_prefix": ["s", "s"], "split": ["s", "s"], "regex_replace_all": ["r", "sn", "sn"],
    "regex_replace_all_literal": ["r", "sn", "sn"], "regex_match": ["r", "sn"], "pattern_match": ["s", "sn"],
    "label_match": ["o", "o"], "to_boolean": ["s"], "add": ["ns", "ns"], "subtract": ["ns", "ns"],
    "multiply": ["ns", "ns"], "divide": ["ns", "ns"], "modulo": ["ns", "ns"], "sum": ["a"], "round": ["n", "n"],
    "base64_decode": ["s"], "base64_encode": ["s"], "path_canonicalize": ["s"], "truncate": ["s", "n"],
    "parse_json": ["s"], "lookup": ["ao", "sn"], "items": ["ao", "s", "s"], "object_from_lists": ["a", "a"],
    "sha256": ["s"], "sha1": ["s"], "md5": ["s"], "time_since": ["e", "t", "t"], "time_add": ["t", "d"],
    "time_parse": ["l", "t"], "time_to_cron": ["t"], "time_utc": ["t"], "time_diff": ["t", "t"],
    "time_before": ["t", "t"], "time_after": ["t", "t"], "time_between": ["t", "t", "t"],
    "time_truncate": ["t", "d"], "nosuch": ["*"],
}  # fmt: skip
SETS = ["In", "AnyIn", "AllIn", "NotIn", "AnyNotIn", "AllNotIn"]
OPERATORS = ["Equals", "NotEquals", "Equal", "NotEqual", "GreaterThan", "GreaterThanOrEquals", "LessThan",
             "LessThanOrEquals", "Equals", "NotEquals", "GreaterThan", "In", "AnyIn", "AllNotIn", "DurationGreaterThan",
             "equals", "Nope"]  # fmt: skip
REGEXES = ["a", "^a", "b$", "[0-9]+", "a|b", "(a)(b)", ".", "", "x*", "[", "a{2}", "\\d", "-"]
TIMES = [t for t in TEXTS if t[:2] == "20"] + ["2023-01-01T00:00:00+05:30", "1999-12-31T23:59:59Z", "nope"]
DURATIONS = ["1h", "30s", "1h30m", "500ms", "-5m", "0", "1.5h", "24h", "7", "x"]


class Maker:
    def __init__(self, rnd: random.Random) -> None:
        self.r = rnd

    def value(self, depth: int = 0) -> Any:
        r = self.r
        roll = r.random()
        if depth > 3 or roll < 0.3:
            return r.choice(TEXTS)
        if roll < 0.45:
            return r.choice(NUMBERS)
        if roll < 0.5:
            return r.choice([True, False, None])
        if roll < 0.75:
            return {r.choice(KEYS): self.value(depth + 1) for _ in range(r.randint(0, 4))}
        kind = r.random()
        n = r.randint(0, 4)
        if kind < 0.3:
            return [r.choice(NUMBERS) for _ in range(n)]
        if kind < 0.6:
            return [r.choice(TEXTS) for _ in range(n)]
        if kind < 0.8:
            return [{r.choice(KEYS): self.value(depth + 2) for _ in range(r.randint(1, 3))} for _ in range(n)]
        return [self.value(depth + 1) for _ in range(n)]

    def literal(self, kinds: str = "*") -> str:
        r = self.r
        kind = r.choice(kinds)
        if kind == "s":
            text = r.choice(TEXTS)
            if "'" not in text and r.random() < 0.6:
                return "'" + text + "'"
            return "`" + json.dumps(text).replace("`", "\\`") + "`"
        if kind == "n":
            return "`" + json.dumps(r.choice(NUMBERS)) + "`"
        if kind == "a":
            return "`" + json.dumps([r.choice(NUMBERS + TEXTS[:8]) for _ in range(r.randint(0, 3))]) + "`"
        if kind == "A":
            pool = NUMBERS if r.random() < 0.5 else TEXTS[:10]
            return "`" + json.dumps([r.choice(pool) for _ in range(r.randint(0, 4))]) + "`"
        if kind == "o":
            return (
                "`" + json.dumps({r.choice(KEYS): r.choice(NUMBERS + TEXTS[:6]) for _ in range(r.randint(0, 3))}) + "`"
            )
        if kind == "r":
            return "'" + r.choice(REGEXES) + "'"
        if kind == "t":
            return "'" + r.choice(TIMES) + "'"
        if kind == "d":
            return "'" + r.choice(DURATIONS) + "'"
        if kind == "e":
            return "''"
        if kind == "l":
            return r.choice(["'2006-01-02T15:04:05Z07:00'", "'1'", "'2006-01-02'"])
        return "`" + json.dumps(self.value(2)).replace("`", "\\`") + "`"

    def name(self) -> str:
        key = self.r.choice(KEYS)
        return key if key.isidentifier() else json.dumps(key)

    def path(self) -> str:
        return ".".join(self.name() for _ in range(self.r.randint(1, 3)))

    def arg(self, kinds: str, depth: int) -> str:
        r = self.r
        if kinds == "&":
            return "&" + self.expression(depth + 1) if r.random() < 0.95 else self.expression(depth + 1)
        roll = r.random()
        if roll < 0.45:
            return self.literal(kinds if kinds != "*" else "snaAo*")
        if roll < 0.8:
            return self.path() if r.random() < 0.7 else "@"
        return self.expression(depth + 1)

    def expression(self, depth: int = 0) -> str:
        r = self.r
        roll = r.random()
        if depth > 3:
            return self.path() if roll < 0.7 else self.literal()
        if roll < 0.22:
            return self.path()
        if roll < 0.42:
            name = r.choice(list(FUNCS))
            wanted = FUNCS[name]
            n = len(wanted) if r.random() < 0.95 else max(0, len(wanted) + r.choice([-1, 1]))
            args = [self.arg(wanted[min(i, len(wanted) - 1)] if wanted else "*", depth) for i in range(n)]
            return f"{name}({', '.join(args)})"
        if roll < 0.5:
            return f"{self.expression(depth + 1)} {r.choice(['==', '!=', '<', '<=', '>', '>='])} {self.arg('*', depth)}"
        if roll < 0.56:
            return f"{self.expression(depth + 1)} {r.choice(['||', '&&', '|'])} {self.expression(depth + 1)}"
        if roll < 0.6:
            return "!" + self.expression(depth + 1)
        if roll < 0.66:
            return f"{self.path()}[{r.choice(['0', '1', '-1', '5', '*', '', ':2', '1:', '::-1', '::2', '::0'])}]"
        if roll < 0.72:
            return f"{self.path()}[?{self.expression(depth + 1)}]" + r.choice(["", "." + self.name(), "[0]"])
        if roll < 0.77:
            return f"{self.path()}[*].{self.name()}" + r.choice(["", "[]", " | [0]"])
        if roll < 0.81:
            return r.choice([f"{self.path()}.*", "*", f"{self.path()}.*.{self.name()}", f"*.{self.name()}"])
        if roll < 0.86:
            return "[" + ", ".join(self.expression(depth + 1) for _ in range(r.randint(1, 3))) + "]"
        if roll < 0.9:
            return (
                "{"
                + ", ".join(f"{r.choice('pqr')}: {self.expression(depth + 1)}" for _ in range(r.randint(1, 3)))
                + "}"
            )
        if roll < 0.94:
            return f"({self.expression(depth + 1)}).{self.name()}"
        if roll < 0.97:
            return self.literal()
        return f"{self.path()} | {self.expression(depth + 1)}"

    def side(self) -> Any:
        r = self.r
        roll = r.random()
        if roll < 0.45:
            inner = self.expression(2) if r.random() < 0.4 else self.path()
            return "{{ " + inner + " }}" if r.random() < 0.85 else "x{{ " + inner + " }}"
        if roll < 0.7:
            return r.choice(TEXTS + DURATIONS + ["1.2.3", "100m", "1Gi", "1024Mi", "2", "2.0", "+3"])
        if roll < 0.85:
            return r.choice(NUMBERS)
        return r.choice([True, False, None, [], [1], ["a"], {}, {"a": 1}, [1, "a"]])

    def condition(self) -> Any:
        r = self.r
        made = {"key": self.side(), "operator": r.choice(OPERATORS), "value": self.side()}
        if r.random() < 0.35:
            # The set operators, on what is in a set and near it: lists, texts that are JSON, wildcards, ranges.
            def one() -> Any:
                return r.choice(
                    [
                        "a",
                        "b",
                        "a*",
                        "*",
                        "**",
                        "?",
                        "",
                        "1",
                        "2.5",
                        "true",
                        "10",
                        "5Mi",
                        "1h",
                        1,
                        2.5,
                        10,
                        1e21,
                        1e16,
                        1e-7,
                        # A number is held to a text as Go prints it, which from a million on is 1e+06.
                        1000000,
                        999999,
                        16777217,
                        0.0001,
                        0.00001,
                        "1000000",
                        "1e+06",
                        "1.6777217e+07",
                        "1e-05",
                        "1e400",
                        # A range is one text of a list and a range at once.
                        "1-5",
                        "0.5-2",
                        "!1-5",
                        "5",
                        True,
                        None,
                        {},
                        {"a": 1},
                        ["a"],
                        "{{ name }}",
                        "{{ a }}",
                    ]
                )

            def some() -> Any:
                if r.random() < 0.45:
                    return [one() for _ in range(r.randint(0, 3))]
                if r.random() < 0.4:
                    return r.choice(
                        [
                            '["a","b"]',
                            '["a*"]',
                            "[]",
                            "null",
                            '["a",1]',
                            "[null]",
                            '{"a":1}',
                            "1-10",
                            "1Mi-10Mi",
                            "5-3",
                            "1h-2h",
                            "a-b",
                            "-1-1",
                            "1!-10",
                            "0-0",
                            ">=1",
                            '"a"',
                        ]
                    )
                return one()

            made = {"key": some(), "operator": r.choice(SETS), "value": some()}
        elif r.random() < 0.08:
            made["operator"] = r.choice(
                ["DurationGreaterThan", "DurationGreaterThanOrEquals", "DurationLessThan", "DurationLessThanOrEquals"]
            )
        if r.random() < 0.03:
            del made[r.choice(["key", "value", "operator"])]
        return made

    def conditions(self) -> Any:
        r = self.r
        roll = r.random()
        if roll < 0.25:
            return [self.condition() for _ in range(r.randint(0, 3))]
        block = {}
        if roll < 0.8:
            block["all"] = [self.condition() for _ in range(r.randint(0, 3))]
        if roll > 0.5:
            block["any"] = [self.condition() for _ in range(r.randint(0, 3))]
        return block

    def element(self, data: dict[str, Any]) -> tuple[str, Any]:
        """A list for a foreach and a document that reads its element: where the controller keeps the whole
        numbers of a map or a list as integers and holds a number alone as a float."""
        r = self.r
        where = r.choice(KEYS[:7])
        if r.random() < 0.8:
            # A list that is surely there, of maps, lists and numbers alone.
            def one() -> Any:
                kind = r.random()
                if kind < 0.5:
                    return {k: r.choice([*NUMBERS, *NUMBERS, [r.choice(NUMBERS)], "a", {"a": r.choice(NUMBERS)}])
                            for k in r.sample(KEYS[:4], r.randint(1, 4))}  # fmt: skip
                if kind < 0.75:
                    return [r.choice(NUMBERS) for _ in range(r.randint(0, 4))]
                return r.choice([*NUMBERS, "a", "5", True, None])

            data[where] = [one() for _ in range(r.randint(1, 3))]
        listed = r.choice([where] * 6 + [f"{where}[*]", f"{where}.*", f"{where}[]", f"values({where})", f"[{where}]"])
        number = "`" + json.dumps(r.choice(NUMBERS)) + "`"
        key = r.choice(KEYS[:4])
        reads = [
            "element",
            f"element.{key}",
            f"element.{key} < {number}",
            f"element.{key} == {number}",
            "to_string(element)",
            f"to_string(element.{key})",
            f"type(element.{key})",
            "type(element)",
            "elementIndex",
            "type(elementIndex)",
            f"elementIndex == {number}",
            "to_string(elementIndex)",
            "element[0]",
            f"element[0] == {number}",
            f"element[?@ > {number}]",
            "sum(element)",
            "max(element)",
            "length(element)",
            f"contains(element, {number})",
            f"add(element.{key}, {number})",
            f"divide(element.{key}, {number})",
            f"element.{key}[0] < {number}",
            f"element.*.{key}",
            "element.*",
            f"element == {number}",
            f"element > {number}",
            "avg(element)",
            f"element.{key} | to_string(@)",
            "sort(element)",
            f"modulo(element.{key}, {number})",
            "element0",
            f"to_number(to_string(element.{key}))",
            "element | " + self.expression(2),
            "element | " + self.expression(2),
        ]
        made = {r.choice(KEYS): "{{ " + r.choice(reads) + " }}" for _ in range(r.randint(1, 3))}
        if r.random() < 0.3:
            made["t"] = "x-{{ " + r.choice(reads) + " }}"
        return listed, made

    def document(self, depth: int = 0) -> Any:
        r = self.r
        roll = r.random()
        if depth > 2 or roll < 0.55:
            parts = []
            for _ in range(r.randint(1, 3)):
                kind = r.random()
                if kind < 0.6:
                    inner = self.expression(2) if r.random() < 0.5 else self.path()
                    pad = r.choice(["", " ", "  "])
                    parts.append("{{" + pad + r.choice(["", "", "", "- "]) + inner + pad + "}}")
                elif kind < 0.9:
                    parts.append(r.choice(["x-", "-", " ", "pre", "\\", "$", "}}", "{", "é"]))
                else:
                    parts.append(r.choice(TEXTS))
            return "".join(parts)
        if roll < 0.6:
            return r.choice(NUMBERS + [True, None])
        if roll < 0.85:
            return {r.choice(KEYS + ["{{a}}", "k-{{name}}"]): self.document(depth + 1) for _ in range(r.randint(1, 3))}
        return [self.document(depth + 1) for _ in range(r.randint(0, 3))]


def tag(v: Any) -> str:
    if v is None:
        return "<nil>"
    if isinstance(v, bool):
        return "bool"
    if type(v) is kv._GoInt:
        return "int"
    if type(v) is kv.Int64:
        return "int64"
    if isinstance(v, int | float):
        return "float64"
    if isinstance(v, str):
        return "string"
    if isinstance(v, dict):
        return "map[string]interface {}"
    if type(v) is kv._Maps:
        return "[]map[string]interface {}"
    if isinstance(v, list):
        return "[]interface {}"
    return "jmespath.expRef"


def same(a: Any, b: Any) -> bool:
    """Two values as JSON holds them: numbers by value, the rest by kind and value."""
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return float(a) == float(b)
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(v, b[k]) for k, v in a.items())
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b, strict=True))
    return False


def has_nan(v: Any) -> bool:
    if isinstance(v, float):
        return math.isnan(v) or math.isinf(v)
    if isinstance(v, dict):
        return any(has_nan(x) for x in v.values())
    return isinstance(v, list) and any(has_nan(x) for x in v)


def mine(case: dict[str, Any]) -> dict[str, Any]:
    """What kyverno_vars says, in the oracle's words."""
    try:
        data = kv.read(case["d"], whole=bool(case.get("k")))
        if "c" in case:
            return {"ok": True, "t": "bool", "v": kv.holds(case["c"], data, case.get("op", ""))}
        if "el" in case:
            # One element of a foreach, as the generate controller puts it into the context.
            found = kv.elements(case["el"], data)
            if case["i"] >= len(found) or found[case["i"]] is None:
                return {"ok": False, "e": "NOELEMENT"}
            v = kv.substitute(kv.read(case["s"]), kv.with_element(data, found[case["i"]], case["i"]))
        elif "q" in case:
            try:
                tree = kv.parse(case["q"])
            except kv.JmesSyntaxError:
                return {"ok": False, "syntax": True}
            v = kv.evaluate(tree, data)
        else:
            v = kv.substitute(kv.read(case["s"]), data, case.get("op", ""))
    except kv._NotFound:
        return {"ok": False, "nf": True}
    except kv.KyvernoError as exc:
        return {"ok": False, "e": str(exc)}
    except kv.NotFollowed as exc:
        return {"nf_here": str(exc)}
    return {"ok": True, "t": tag(v), "v": v}


def agree(case: dict[str, Any], got: dict[str, Any], want: dict[str, Any]) -> str:
    """'' where the two say the same, else what differs."""
    if "panic" in want:
        return "Kyverno panics and a value or an error was answered"
    if not want["ok"]:
        if want.get("e", "").startswith("SHAPE"):
            return "Kyverno does not take conditions of this shape, and they were answered"
        if got.get("ok"):
            return "Kyverno has an error and a value was answered"
        if "q" in case:
            if want.get("e", "").startswith("SYNTAX") != bool(got.get("syntax")):
                return "one of the two takes it for a syntax error"
            if bool(want.get("nf")) != bool(got.get("nf")):
                return "one of the two takes it for a missing field"
        return ""
    if not got.get("ok"):
        return "Kyverno has a value and an error was answered"
    if "q" in case and got["t"] != want["t"]:
        return f"the Go type: {got['t']} here, {want['t']} in Kyverno"
    if "unmarshalable" in want:
        return "" if has_nan(got["v"]) else "Kyverno has a NaN or an infinity"
    if has_nan(got["v"]) or not same(got["v"], want["v"]):
        return "the value"
    return ""


def ask_oracle(binary: str, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    text = "".join(json.dumps(c) + "\n" for c in cases)
    p = subprocess.run([binary], input=text, capture_output=True, text=True, timeout=900, check=False)
    lines = p.stdout.splitlines()
    if len(lines) != len(cases):
        raise SystemExit(f"the oracle answered {len(lines)} of {len(cases)} cases: {p.stderr[:300]}")
    return [json.loads(line) for line in lines]


def ask_kyverno(binary: str, cases: list[dict[str, Any]]) -> list[dict[str, Any] | None]:
    """`kyverno jp query`, which prints the value as JSON or an error; it says nothing of Go types."""
    out: list[dict[str, Any] | None] = []
    with tempfile.TemporaryDirectory() as tmp:
        for case in cases:
            if "q" not in case:
                out.append(None)
                continue
            data = Path(tmp) / "d.json"
            data.write_text(json.dumps(case["d"]), encoding="utf-8")
            p = subprocess.run([binary, "jp", "query", "-i", str(data), case["q"]], capture_output=True, text=True,
                               timeout=60, check=False)  # fmt: skip
            if p.returncode != 0 and "error marshalling result to JSON" in p.stderr:
                out.append({"ok": True, "t": None, "unmarshalable": p.stderr[-80:]})  # a NaN it cannot print
                continue
            if p.returncode != 0:
                syntax = "SyntaxError" in p.stderr or "failed to compile" in p.stderr.lower()
                out.append({"ok": False, "e": ("SYNTAX " if syntax else "") + p.stderr[-200:],
                            "nf": "Unknown key" in p.stderr})  # fmt: skip
                continue
            body = p.stdout.split("\n", 1)[1] if p.stdout.startswith("#") else p.stdout
            try:
                out.append({"ok": True, "v": json.loads(body), "t": None})
            except ValueError:
                out.append(None)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--oracle", help="the Go program built from --print-oracle-source")
    ap.add_argument("--kyverno", help="the kyverno command line, version 1.19 (slow: one process a case)")
    ap.add_argument("--print-oracle-source", action="store_true")
    ap.add_argument("--cases", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--min-decided", type=float, default=0.6, help="the least share of cases that must be decided")
    ap.add_argument("--record", type=Path, help="write a sample of cases with Kyverno's answers, for the tests")
    ap.add_argument("--record-size", type=int, default=1500)
    ap.add_argument("--show", type=int, default=15, help="how many differences to print")
    args = ap.parse_args()
    if args.print_oracle_source:
        print(GO_SOURCE.strip())
        return 0
    if not args.oracle and not args.kyverno:
        ap.error("one of --oracle and --kyverno is needed")
    if args.oracle:
        # The Go program is built against a stand-in for the library that cuts texts; only the released binary cuts.
        FUNCS.pop("truncate")
    rnd = random.Random(args.seed)  # noqa: S311
    maker = Maker(rnd)
    cases: list[dict[str, Any]] = []
    for i in range(args.cases):
        data = {k: maker.value(1) for k in rnd.sample(KEYS, rnd.randint(2, 7))}
        if i % 8 == 5 and args.oracle:
            cases.append({"c": maker.conditions(), "d": data})
        elif i % 8 == 1 and args.oracle:
            listed, document = maker.element(data)
            cases.append({"el": listed, "i": rnd.choice([0, 0, 0, 0, 0, 1, 2]), "s": document, "d": data})
        elif i % 4 == 3 and args.oracle:
            case = {"s": maker.document(), "d": data}
            if rnd.random() < 0.1:
                case["op"] = "DELETE"
                data["request"] = {"object": maker.value(1), "oldObject": maker.value(1)}
            cases.append(case)
        else:
            cases.append({"q": maker.expression(), "d": data})
        if args.oracle and rnd.random() < 0.3:
            cases[-1]["k"] = True
    wanted: list[Any] = ask_oracle(args.oracle, cases) if args.oracle else ask_kyverno(args.kyverno, cases)
    counts: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    differences: list[str] = []
    record: list[dict[str, Any]] = []
    for case, want in zip(cases, wanted, strict=True):
        if want is None:
            counts["the oracle said nothing readable"] += 1
            continue
        got = mine(case)
        kind = ("expression" if "q" in case else "conditions" if "c" in case
                else "foreach element" if "el" in case else "document")  # fmt: skip
        if "nf_here" in got:
            counts[f"{kind}: not followed"] += 1
            reasons[got["nf_here"][:70]] += 1
            continue
        if want.get("t") is None and want.get("ok"):
            got["t"] = None
        said = agree(case, got, want)
        if said:
            counts[f"{kind}: DIFFERENT"] += 1
            shown = json.dumps(case, ensure_ascii=False)[:700]
            theirs = json.dumps(want, ensure_ascii=False)[:300]
            differences.append(f"{said}\n    case {shown}\n    here {str(got)[:300]}\n    kyverno {theirs}")
            continue
        word = "a value" if want["ok"] else "an error"
        counts[f"{kind}: the same, {word}"] += 1
        if len(record) < args.record_size and rnd.random() < args.record_size / max(1, args.cases) * 1.6:
            record.append({**case, "want": want})
    total = len(cases)
    decided = sum(n for k, n in counts.items() if "the same" in k)
    different = sum(n for k, n in counts.items() if "DIFFERENT" in k)
    for k, n in sorted(counts.items()):
        print(f"{n:7d}  {k}")
    print(f"{total:7d}  cases, {decided} decided the same ({decided / max(1, total):.1%})")
    for reason, n in reasons.most_common(12):
        print(f"         not followed {n:5d}: {reason}")
    for d in differences[: args.show]:
        print("DIFFERENT:", d)
    if args.record and not different:
        kept = {"source": "Kyverno 1.19.2, pkg/engine/jmespath and pkg/engine/variables", "cases": record}
        lines = ",\n".join(json.dumps(c, ensure_ascii=True, sort_keys=True) for c in record)
        text = '{"source": ' + json.dumps(kept["source"]) + ', "cases": [\n' + lines + "\n]}\n"
        args.record.write_text(text, encoding="utf-8")
        print(f"recorded {len(record)} cases in {args.record}")
    if different:
        print(f"FAILED: {different} answers differ from Kyverno's")
        return 1
    if decided == 0:
        print("FAILED: nothing was compared")
        return 1
    if decided / total < args.min_decided:
        print(f"FAILED: only {decided / total:.1%} of the cases were decided, below {args.min_decided:.0%}")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
