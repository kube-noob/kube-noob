#!/usr/bin/env python3
"""Hold kube_noob.goyaml to the YAML reader of kubectl and Kyverno: made-up documents, each read by both (G655).

``sigs.k8s.io/yaml`` turns a document into JSON, and what a scalar without quotes is (a number, a truth value, a
text) is decided on the way. This builds a few lines of Go around it and compares its answer with ``goyaml``'s, types
and all. Any difference fails the run, and so does a run that compared too little.

    python scripts/yaml_parity.py --rounds 40000
    python scripts/yaml_parity.py --rounds 0 --record tests/data/go_yaml_answers.json

One oddity of syntax is left out of what is made up: a scalar that ends in a colon inside ``[ ]`` or ``{ }``, as in
``[a:, b]``, which PyYAML takes for a key without a value and go-yaml for the text ``a:``.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

from kube_noob.goyaml import GoLoader

VERSION = "v1.6.0"  # what Kyverno 1.19 and kubectl 1.35 are built with
GO_SOURCE = r"""
package main

import (
	"bufio"
	"encoding/json"
	"os"

	"sigs.k8s.io/yaml"
)

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	dec := json.NewDecoder(in)
	for {
		var doc string
		if dec.Decode(&doc) != nil {
			return
		}
		b, err := yaml.YAMLToJSON([]byte(doc))
		if err != nil {
			b = []byte("null")
		}
		e, _ := json.Marshal(err != nil)
		out.WriteString("{\"err\":" + string(e) + ",\"ok\":" + string(b) + "}\n")
	}
}
"""

SCALARS = [
    "1:30", "190:20:30", "0o17", "017", "0x1F", "0X1F", "0b11", "0B11", "1_000", "1__0", "yes", "on", "Y", "NO",
    "~", ".5", "+.5", "1e3", "1E3", "1.e3", "1e+3", "1E-1", "+1", "0.", "0755", "08", "09.5", "0o8", "0x",
    "0xg", "-0x10", "-0b11", "+0b1", "1.5e", "=", "<<", "null", ".inf", "-.inf", ".nan", "1e400", "-1e400",
    "9223372036854775807", "9223372036854775808", "18446744073709551615", "18446744073709551616",
    "-9223372036854775808", "-9223372036854775809", "+9223372036854775808", "2024-01-01", "2024-1-1",
    "2024-13-01", "2024-02-30", "2001-12-14t21:59:43.10-05:00", "2001-12-14T21:59:43Z", "0_1", "_1", "1_",
    "-_1", "-", "+", ".", "..", "-.", "+.", "1,000", "1.0", "1.50", "100000000000000000000", "1e20", "1e21",
    "1e-7", "0.1", "-0.0", "-0", "+0", "00", "0_0", "1.2.3", "10.0.0.1", "1/2", "80", ".5_0", "._5", ".5_",
    ".5e1_0", "0.5e1", "1e3f", "T", "F", "t", "n", "N", "y", "off", "Off", "oFF", "tRuE", "NULL", "nULL",
    "0b-101", "0b+1", "0b_1", "-0b-1",
]  # fmt: skip
SCALARS += ["2001-12-14 21:59:43.10", "2001-12-14 21:59:43"]
LETTERS = "0123456789+-._eExXoObBaAfFyYnN:~TtZ "


def answers(docs: list[str], go: str, gopath: str | None) -> list[dict[str, Any]]:
    env = dict(os.environ)
    with tempfile.TemporaryDirectory() as d:
        where = Path(d)
        (where / "main.go").write_text(GO_SOURCE)
        if gopath:
            env.update(GOPATH=gopath, GO111MODULE="off")
        else:
            for step in (["mod", "init", "reader"], ["get", f"sigs.k8s.io/yaml@{VERSION}"]):
                subprocess.run([go, *step], cwd=where, check=True, capture_output=True, env=env, timeout=300)
        subprocess.run([go, "build", "-o", "reader", "main.go"], cwd=where, check=True, env=env, timeout=300)
        given = "\n".join(json.dumps(doc) for doc in docs)
        ran = subprocess.run(
            [str(where / "reader")], input=given, capture_output=True, text=True, check=True, timeout=600
        )
    return [json.loads(line) for line in ran.stdout.splitlines()]


def as_json(value: Any) -> Any:
    """Numbers as JSON has them, where one that is whole is the same with a fraction of nothing."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and value.is_integer() and abs(value) < 2**63:
        return int(value)
    if isinstance(value, int) and abs(value) >= 2**63:
        return float(value)
    if isinstance(value, dict):
        return {k: as_json(v) for k, v in value.items()}
    return [as_json(v) for v in value] if isinstance(value, list) else value


def here(doc: str) -> dict[str, Any]:
    try:
        return {"err": False, "ok": yaml.load(doc, Loader=GoLoader)}  # noqa: S506 -- a SafeLoader
    except yaml.YAMLError:
        return {"err": True, "ok": None}


def same(mine: dict[str, Any], theirs: dict[str, Any]) -> bool:
    def text(a: dict[str, Any]) -> str:
        return json.dumps([a["err"], as_json(a["ok"])], sort_keys=True)

    return text(mine) == text(theirs)


def fixed() -> list[str]:
    out: list[str] = []
    for s in SCALARS:
        out += [f"a: {s}", f"{s}: v", f"a: !!str {s}", f"a: '{s}'", f"- {s}", f"a: !!int {s}", f"a: !!float {s}"]
    return out


def made_up(r: random.Random) -> str:
    def one(flow: bool = False) -> str:
        if r.random() < 0.5:
            return r.choice(SCALARS).replace(",", "") if flow else r.choice(SCALARS)
        text = "".join(r.choice(LETTERS) for _ in range(r.randint(1, 8))).strip()
        return (text.rstrip(": ") if flow else text) or "x"

    tag = r.choice(["int", "float", "bool", "null", "str"])
    return r.choice([
        f"a: {one()}", f"{one()}: {one()}", f"[{one(True)}, {one(True)}]", f'a: {{b: {one(True)}, c: "{one()}"}}',
        f"a: !!{tag} {one()}", f"x: &a {{k: {one(True)}, z: 1}}\ny: {{<<: *a, z: {one(True)}}}",
    ])  # fmt: skip


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rounds", type=int, default=40000, help="made-up documents beside the written ones")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--go", default="go")
    ap.add_argument("--gopath", help="build from this GOPATH, without the network")
    ap.add_argument("--record", type=Path, help="write the documents and Go's answers here")
    args = ap.parse_args()
    r = random.Random(args.seed)  # noqa: S311  # made-up test data, and the seed is what makes a document again
    docs = fixed() + [made_up(r) for _ in range(args.rounds)]
    theirs = answers(docs, args.go, args.gopath)
    if len(theirs) != len(docs):
        print(f"error: {len(theirs)} answers to {len(docs)} documents", file=sys.stderr)
        return 1
    differ = [(d, t, here(d)) for d, t in zip(docs, theirs, strict=True) if not same(here(d), t)]
    refused = sum(t["err"] for t in theirs)
    print(f"{len(docs)} documents, {len(docs) - refused} read and {refused} refused by Go; {len(differ)} different")
    for doc, theirs_, mine in differ[:20]:
        print(f"  {doc!r}: Go {json.dumps(theirs_)[:120]}, here {json.dumps(mine)[:120]}")
    if args.record:
        rows = [[d, None if t["err"] else t["ok"], t["err"]] for d, t in zip(docs, theirs, strict=True)]
        args.record.write_text(json.dumps(rows, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    return 1 if differ or len(docs) - refused < 300 else 0


if __name__ == "__main__":
    sys.exit(main())
