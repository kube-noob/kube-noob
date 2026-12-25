#!/usr/bin/env python3
"""Write `src/kube_noob/data/kyverno_merge_keys.json`: which lists kustomize merges by a key (G670).

Kyverno 1.19 merges a `patchStrategicMerge` with kustomize (kyaml 0.21), and kyaml merges a list by a key only where
the schema it carries says so. That schema is not Kubernetes' of today: it is the one of Kubernetes 1.21 that is built
into kyaml. So the table cannot be read off a cluster. It is read off kyaml itself, by the Go program below, built in
a tree that has `sigs.k8s.io/kustomize/kyaml` (Kyverno's own, or Kubernetes' vendor directory):

  python scripts/kyverno_merge_keys.py --go > main.go && go build -o dump . && ./dump > raw.json
  python scripts/kyverno_merge_keys.py raw.json

The table is cut down to what a merge needs: a type is kept where a list that is merged is in it or below it, and of
its fields only those that are such a list or lead to one. `--check raw.json` fails where the file differs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parents[1] / "src" / "kube_noob" / "data" / "kyverno_merge_keys.json"

GO = r"""
package main

import (
	"encoding/json"
	"os"
	"sort"
	"strings"

	"sigs.k8s.io/kustomize/kyaml/openapi"
)

type field struct {
	Ref   string   `json:"r,omitempty"` // definition the field's value (or its items, or its additionalProperties) is
	Shape string   `json:"s,omitempty"` // "", "list", "map"
	Merge bool     `json:"m,omitempty"`
	Keys  []string `json:"k,omitempty"`
	MapKeys  []string `json:"mk,omitempty"`
	Strategy string `json:"st,omitempty"`
	Type string `json:"t,omitempty"`
}

func main() {
	sch := openapi.Schema()
	defs := map[string]map[string]field{}
	roots := map[string]string{}
	for name, d := range sch.Definitions {
		short := name
		fields := map[string]field{}
		for fname, p := range d.Properties {
			f := field{}
			if len(p.Type) == 1 { f.Type = p.Type[0] }
			ref := p.Ref.String()
			pp := p
			if len(p.Type) == 1 && p.Type[0] == "array" && p.Items != nil && p.Items.Schema != nil {
				f.Shape = "list"
				ref = p.Items.Schema.Ref.String()
				_ = pp
			} else if p.AdditionalProperties != nil && p.AdditionalProperties.Schema != nil {
				f.Shape = "map"
				ref = p.AdditionalProperties.Schema.Ref.String()
				if a := p.AdditionalProperties.Schema; len(a.Type) == 1 && a.Type[0] == "array" {
					f.Shape = "maplist"
				}
			}
			f.Ref = strings.TrimPrefix(ref, "#/definitions/")
			if s, ok := p.Extensions.GetString("x-kubernetes-patch-strategy"); ok {
				f.Strategy = s
				f.Merge = true
			}
			if s, ok := p.Extensions.GetString("x-kubernetes-patch-merge-key"); ok {
				f.Keys = []string{s}
			}
			if v, ok := p.Extensions["x-kubernetes-list-map-keys"]; ok {
				if l, ok := v.([]interface{}); ok {
					for _, x := range l {
						f.MapKeys = append(f.MapKeys, x.(string))
					}
				}
			}
			if f.Ref != "" || f.Merge || len(f.Keys) > 0 || f.Shape != "" {
				fields[fname] = f
			}
		}
		defs[short] = fields
		if v, ok := d.Extensions["x-kubernetes-group-version-kind"]; ok {
			if l, ok := v.([]interface{}); ok {
				for _, x := range l {
					m := x.(map[string]interface{})
					g, _ := m["group"].(string)
					ver, _ := m["version"].(string)
					k, _ := m["kind"].(string)
					av := ver
					if g != "" {
						av = g + "/" + ver
					}
					roots[av+"/"+k] = short
				}
			}
		}
	}
	keys := []string{}
	for k := range roots {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]interface{}{"roots": roots, "defs": defs}
	b, _ := json.Marshal(out)
	os.Stdout.Write(b)
}
"""


def keys_of(field: dict[str, Any]) -> list[str] | None:
    """`PatchStrategyAndKeyList`: None where the list is not merged, no key for a list of plain values."""
    if "merge" not in str(field.get("st") or "").split(","):
        return None
    return list(field["mk"]) if field.get("mk") else list(field.get("k") or [])


def table(raw: dict[str, Any]) -> str:
    roots, defs = raw["roots"], raw["defs"]
    matters: set[str] = set()
    grew = True
    while grew:
        grew = False
        for name, fields in defs.items():
            if name not in matters and any(keys_of(f) is not None or f.get("r") in matters for f in fields.values()):
                matters.add(name)
                grew = True
    numbers: dict[str, int] = {}

    def number(name: str) -> int:
        return numbers.setdefault(name, len(numbers))

    todo = sorted(set(roots.values()) & matters, reverse=True)
    for name in sorted(todo):
        number(name)
    types: dict[str, dict[str, list[Any]]] = {}
    seen: set[str] = set()
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        row: dict[str, list[Any]] = {}
        for field, said in sorted(defs[name].items()):
            keys = keys_of(said)
            ref = said.get("r") if said.get("r") in matters else None
            if (keys is None and ref is None) or said.get("s") == "maplist":
                continue
            row[field] = [said.get("s", ""), number(ref) if ref else -1, keys]
            if ref:
                todo.append(ref)
        types[str(number(name))] = row
    kinds = {k: numbers[v] for k, v in sorted(roots.items()) if v in matters and not k.endswith("List")}
    text = json.dumps({"roots": kinds, "types": types}, separators=(",", ":"), sort_keys=True)
    lines, line = [], ""
    for piece in text.replace(",", ",\x00").split("\x00"):
        if len(line) + len(piece) > 116:
            lines.append(line)
            line = ""
        line += piece
    return "\n".join([*lines, line]) + "\n"


def main() -> int:
    args = sys.argv[1:]
    if args == ["--go"]:
        print(GO.strip())
        return 0
    check = "--check" in args
    files = [a for a in args if a != "--check"]
    if len(files) != 1:
        print((__doc__ or "").strip(), file=sys.stderr)
        return 2
    made = table(json.loads(Path(files[0]).read_text(encoding="utf-8")))
    if check:
        same = OUT.read_text(encoding="utf-8") == made
        print("the table is what kyaml says" if same else f"{OUT} differs from what kyaml says")
        return 0 if same else 1
    OUT.write_text(made, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
