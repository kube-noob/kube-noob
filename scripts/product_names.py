"""Make data/product_names.tsv again: which package a vendor means by a product's name in the CVE List (G699).

Usage: product_names.py ADVISORIES RECORDS [RECORDS ...]

ADVISORIES is a folder with a clone of github.com/github/advisory-database, RECORDS are archives or folders of the CVE
List. Writes the lines to standard output, and to standard error how often a name that earlier CVEs had shown was right
for the next one, which is the number that `kube_noob.vuln.names` states.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from kube_noob.vuln import early
from kube_noob.vuln.reports import _dicts, _s

KIND = {
    "npm": "npm", "PyPI": "pypi", "Go": "golang", "Packagist": "composer", "Maven": "maven", "crates.io": "cargo",
    "RubyGems": "gem", "NuGet": "nuget", "Hex": "hex",
}  # fmt: skip
Key = tuple[str, str]


def order(cve: str) -> tuple[int, ...]:
    return tuple(map(int, cve.split("-")[1:]))


def advisories(folder: Path) -> dict[str, dict[Key, set[str]]]:
    """CVE -> each package that a reviewed advisory names for it, with the versions that have the fix."""
    out: dict[str, dict[Key, set[str]]] = {}
    for path in folder.rglob("github-reviewed/**/GHSA-*.json"):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("withdrawn"):
            continue
        for cve in (a for a in doc.get("aliases", []) if a.startswith("CVE-")):
            for a in doc.get("affected", []):
                key = (KIND.get(a["package"]["ecosystem"], ""), a["package"]["name"])
                fixes = {e["fixed"] for r in a.get("ranges", []) for e in r["events"] if "fixed" in e}
                out.setdefault(cve, {}).setdefault(key, set()).update(fixes)
    return out


def shown(known: dict[str, dict[Key, set[str]]], paths: list[Path]) -> dict[Key, dict[str, dict[Key, bool | None]]]:
    """Vendor and product -> CVE -> package -> whether both name the same version with the fix, None without one."""
    out: dict[Key, dict[str, dict[Key, bool | None]]] = defaultdict(dict)
    source = early.Records()
    for path in paths:
        for _, raw in source.of(path):
            doc = early.record(raw)
            cve = doc["cveMetadata"]["cveId"] if doc else ""
            if not doc or doc["cveMetadata"]["state"] != "PUBLISHED" or cve not in known:
                continue
            for e in _dicts(doc["containers"]["cna"].get("affected")):
                name = (_s(e.get("vendor"), 200).strip().lower(), _s(e.get("product"), 200).strip().lower())
                if early._named(e) or set(name) & early._NO_NAME or not all(map(str.isprintable, name)):
                    continue
                ends = {b for v in _dicts(e.get("versions")) for r in early._bounds(v) or [] for _, b in r}
                said = out[name].setdefault(cve, {})
                for key, fixes in known[cve].items():
                    said[key] = bool(fixes & ends) or bool(said.get(key)) if fixes else said.get(key)
    return out


def one_package(cves: dict[str, dict[Key, Any]]) -> Key | None:
    """The package that all of these CVEs are about, when it is one and no fix speaks against it."""
    keys = {k for said in cves.values() for k in said}
    return (
        next(iter(keys)) if len(keys) == 1 and all(v is not False for s in cves.values() for v in s.values()) else None
    )


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    names = shown(advisories(Path(sys.argv[1])), [Path(p) for p in sys.argv[2:]])
    for vendor, product in sorted(names):
        cves = names[vendor, product]
        key = one_package(cves)
        good = sorted((c for c, said in cves.items() if any(said.values())), key=order)
        if key and key[0] and good and key[1].isprintable():
            print(vendor, product, "/".join(key), len(good), good[-1], sep="\t")
    for many in (1, 2, 3, 5):
        right = wrong = 0
        for cves in names.values():
            row = sorted(cves, key=order)
            for i in range(many, len(row)):
                if key := one_package({c: cves[c] for c in row[:i]}):
                    right, wrong = (
                        (right + 1, wrong) if cves[row[i]].get(key, False) is not False else (right, wrong + 1)
                    )
        print(f"after {many}: {right} right, {wrong} wrong", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
