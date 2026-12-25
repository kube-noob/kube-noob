#!/usr/bin/env python3
"""Hold kube_noob.re2 to Go's own regexp: made-up patterns on made-up texts, each answered by both (G648).

CEL's ``matches``, ``find`` and ``findAll`` on an API server are Go's ``regexp``. ``kube_noob.re2`` reads and matches
the same patterns without Go. This builds a few lines of Go that answer for the real thing and compares: whether the
pattern is taken at all, whether it matches, the first match and every match. A pattern kube-noob says it cannot
follow is counted and is no difference; any other difference fails the run, and so does a run that compared nothing.

    python scripts/regexp_parity.py --rounds 5000
    python scripts/regexp_parity.py --rounds 700 --record tests/data/go_regexp_answers.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from kube_noob import re2

GO_SOURCE = r"""
package main

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
)

type In struct {
	P string `json:"p"`
	T string `json:"t"`
	N int    `json:"n"`
}
type Out struct {
	Err   bool     `json:"err"`
	M     bool     `json:"m"`
	F     string   `json:"f"`
	Found bool     `json:"found"`
	All   []string `json:"all"`
}

func main() {
	r := bufio.NewReaderSize(os.Stdin, 1<<24)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	dec := json.NewDecoder(r)
	enc := json.NewEncoder(w)
	for {
		var in In
		if err := dec.Decode(&in); err != nil {
			return
		}
		re, err := regexp.Compile(in.P)
		if err != nil {
			enc.Encode(Out{Err: true})
			continue
		}
		loc := re.FindStringIndex(in.T)
		all := re.FindAllString(in.T, in.N)
		if all == nil {
			all = []string{}
		}
		enc.Encode(Out{M: re.MatchString(in.T), F: re.FindString(in.T), Found: loc != nil, All: all})
	}
}
"""

ATOMS = [
    "a",
    "b",
    "c",
    "k",
    "K",
    "s",
    "1",
    "_",
    " ",
    "\n",
    "-",
    ".",
    "é",
    "\u212a",
    "\u017f",
    "ab",
    "abc",
    r"\d",
    r"\w",
    r"\s",
    r"\D",
    r"\W",
    r"\S",
    r"\b",
    r"\B",
    r"\A",
    r"\z",
    "^",
    "$",
    "[a-c]",
    "[^a]",
    "[abk]",
    "[^\\n]",
    "[[:alpha:]]",
    "[[:^digit:]]",
    "[a-]",
    "[]a]",
    "[^]a]",
    "[\\d-z]",
    "[[:word:]x]",
    r"\.",
    r"\*",
    r"\x41",
    r"\x{61}",
    r"\141",
    r"\10",
    r"\0",
    r"\n",
    r"\t",
    r"\Qa.b\E",
    "(?i)",
    "(?s)",
    "(?m)",
    "(?U)",
    "(?-i)",
    "(?i:k)",
    "(?s:.)",
    "(?im)",
    "{",
    "}",
    "]",
    "a{,3}",
    "{2",
    "a{2}",
    "a{1,2}",
    "a{2,}",
    "b{0}",
    "b{0,1}",
    r"\_",
    r"\-",
    "(?P<n>a)",
    "(?<m>b)",
    ",",
    ":",
    "x",
    "\t",
    "a|",
    "|",
    "()",
    "(|a)",
]
ODD = [
    r"\N{DIGIT ONE}",
    r"\u0041",
    "(?a)",
    r"\Z",
    r"\C",
    r"\1",
    r"\8",
    "(?=a)",
    "(?!a)",
    "(?<=a)",
    "a++",
    "a**",
    "a{2}{3}",
    "*",
    "+a",
    "(*)",
    "a{1001}",
    "(a{2}){600}",
    "a{3,2}",
    "[z-a]",
    "[[:foo:]]",
    "[a",
    "(a",
    "a)",
    "\\",
    r"\x{110000}",
    r"\x4",
    r"\q",
    "(?P<n>a)(?P<n>b)",
    "(?P<>a)",
    "(?P=n)",
    "(?i-)",
    "(?-)",
    "(?)",
    r"\pL",
    r"\p{Greek}",
    "[\\pN]",
    "(?x)",
    "a{01}",
    "a{1000}",
    "(a{10}){100}",
    "(a{10}){101}",
    "a{2,1000}",
    r"\x{000041}",
    r"[\b]",
    r"\E",
    "a{1}{2}",
    "a*?",
    "a+?",
    "a??",
    "a{2}?",
    "a*??",
    "^*",
    "$+",
    r"\b+",
    "(?i)*",
    "a(?i)*",
]
TEXT = [
    "a",
    "b",
    "c",
    "k",
    "K",
    "s",
    "S",
    "1",
    "_",
    " ",
    "\n",
    "-",
    ".",
    "é",
    "\u212a",
    "\u017f",
    "ab",
    "abc",
    "aaa",
    "A",
    "{",
    "}",
    ",3",
    "]",
    "\t",
    "x",
    ":",
    "\x08",
    "\x00",
    "aa",
    "ka",
    "\u00e9a",
    "*",
]


def pattern(r: random.Random) -> str:
    def piece(depth: int) -> str:
        k = r.random()
        if k < 0.07:
            return r.choice(ODD)
        if k < 0.55 or depth > 2:
            p = r.choice(ATOMS)
        elif k < 0.75:
            p = "(" + "".join(piece(depth + 1) for _ in range(r.randint(0, 3))) + ")"
        elif k < 0.85:
            p = "(?:" + "|".join(piece(depth + 1) for _ in range(r.randint(1, 3))) + ")"
        else:
            p = piece(depth + 1) + "|" + piece(depth + 1)
        if r.random() < 0.3:
            p += r.choice(["*", "+", "?", "*?", "+?", "??", "{2}", "{0,2}", "{1,}", "{2,3}?"])
        return p

    return "".join(piece(0) for _ in range(r.randint(1, 4)))


def cases(seed: int, rounds: int) -> list[dict[str, Any]]:
    r = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a case again
    out = []
    for _ in range(rounds):
        p = pattern(r)
        for _ in range(4):
            text = "".join(r.choice(TEXT) for _ in range(r.randint(0, 7)))
            out.append({"p": p, "t": text, "n": r.choice([-1, -1, 0, 1, 2])})
    return out


def here(p: str, t: str, n: int) -> dict[str, Any] | None:
    """What kube-noob says, in the shape of Go's answer; None where it says it cannot follow."""
    try:
        re2.compiled(p)
    except re2.Re2Error:
        return {"err": True}
    except re2.Re2Unsupported:
        return None
    try:
        found = re2.find(p, t)
        return {"err": False, "m": re2.matches(p, t), "f": found or "", "found": found is not None,
                "all": re2.find_all(p, t, n)}  # fmt: skip
    except re2.Re2Unsupported:
        return None


def same(go: dict[str, Any], mine: dict[str, Any]) -> bool:
    if go["err"] or mine["err"]:
        return bool(go["err"]) and bool(mine["err"])
    return all(go[k] == mine[k] for k in ("m", "f", "found", "all"))


def ask_go(go: str, asked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "main.go").write_text(GO_SOURCE, encoding="utf-8")
        (Path(tmp) / "go.mod").write_text("module oracle\n\ngo 1.22\n", encoding="utf-8")
        built = subprocess.run([go, "build", "-o", "oracle", "."], cwd=tmp, capture_output=True, text=True, check=False)
        if built.returncode:
            raise SystemExit(f"could not build the Go program: {built.stderr[:400]}")
        ran = subprocess.run([str(Path(tmp) / "oracle")], input="\n".join(json.dumps(c) for c in asked),
                             capture_output=True, text=True, check=False, timeout=1800)  # fmt: skip
    told = [json.loads(line) for line in ran.stdout.splitlines()]
    if len(told) != len(asked):
        raise SystemExit(f"Go answered {len(told)} of {len(asked)} cases: {ran.stderr[:400]}")
    return told


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--go", default="go", help="the go command")
    ap.add_argument("--rounds", type=int, default=2000, help="made-up patterns, each on four made-up texts")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--record", type=Path, help="write the cases with Go's answers, for the tests to replay")
    args = ap.parse_args()
    asked = cases(args.seed, args.rounds)
    told = ask_go(args.go, asked)
    version = subprocess.run([args.go, "version"], capture_output=True, text=True, check=False).stdout.strip()
    if args.record:
        rows = [[c["p"], c["t"], c["n"], g] for c, g in zip(asked, told, strict=True)]
        kept = json.dumps({"go": version, "cases": rows}, ensure_ascii=True, separators=(",", ":"))
        args.record.write_text(kept + "\n", encoding="utf-8")
    counts = {"the same": 0, "refused by both": 0, "not followed here": 0, "different": 0}
    for c, g in zip(asked, told, strict=True):
        mine = here(c["p"], c["t"], c["n"])
        if mine is None:
            counts["not followed here"] += 1
        elif not same(g, mine):
            counts["different"] += 1
            if counts["different"] <= 20:
                print(f"DIFFERENT {json.dumps(c, ensure_ascii=True)}\n   go:   {json.dumps(g)}")
                print(f"   here: {json.dumps(mine)}")
        elif g["err"]:
            counts["refused by both"] += 1
        else:
            counts["the same"] += 1
    print(f"{len(asked)} cases against {version}: " + ", ".join(f"{v} {k}" for k, v in counts.items()))
    if counts["the same"] < len(asked) // 4 or counts["refused by both"] < len(asked) // 50:
        print("too little was compared for this to be a proof of anything", file=sys.stderr)
        return 1
    return 1 if counts["different"] else 0


if __name__ == "__main__":
    sys.exit(main())
