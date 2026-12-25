"""Hold `kube-noob vuln sbom-diff` to real images and a real scanner (G667).

Usage (in CI, with docker and trivy): python scripts/sbom_diff_test.py

Trivy writes an SBOM of two versions of each image, in both formats. What the command says was added, removed, made
newer or older is held to what the package manager inside each image lists, and for Debian to how dpkg itself orders
versions. npm shows what is made of several versions of one package beside each other.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))
from image_diff_test import ASK, PAIRS, run

from kube_noob.vuln import sbom_diff

failed: list[str] = []


def expect(title: str, ok: bool, detail: object) -> None:
    if not ok:
        failed.append(title)
    print(f"::{'notice' if ok else 'error'} title=sbom-diff {title}::{'ok' if ok else 'FAIL'} {str(detail)[:900]}")


def listed(kind: str, image: str) -> dict[str, set[str]]:
    """The packages the image's own package manager lists: name -> versions."""
    out: dict[str, set[str]] = {}
    for line in run("docker", "run", "--rm", "--entrypoint", ASK[kind][0], image, *ASK[kind][1:]).splitlines():
        parts = line.split()
        if not parts or (kind == "dpkg" and parts[-1] != "installed"):
            continue
        if kind == "apk":
            name, version, build = parts[0].rsplit("-", 2)
            out.setdefault(name, set()).add(f"{version}-{build}")
        elif parts[0] != "gpg-pubkey":
            out.setdefault(parts[0], set()).add(parts[1].removeprefix("0:"))
    return out


def own(shown: str) -> str:
    """`deb zlib1g:amd64` is zlib1g."""
    return shown.partition(" ")[2].partition(":")[0]


def later(a: str, b: str) -> bool:
    order = [shutil.which("dpkg") or "dpkg", "--compare-versions", a, "gt", b]
    return subprocess.run(order, check=False).returncode == 0


def main() -> int:
    for title, (before, after) in PAIRS.items():
        kind = title.partition(",")[0]
        truth = [listed(kind, image) for image in (before, after)]
        added, removed = truth[1].keys() - truth[0].keys(), truth[0].keys() - truth[1].keys()
        other = {n for n in truth[0].keys() & truth[1].keys() if truth[0][n] != truth[1][n]}
        for form in ("cyclonedx", "spdx-json"):
            with tempfile.TemporaryDirectory() as held:
                made: list[Any] = []
                for n, image in enumerate((before, after)):
                    at = Path(held) / f"{n}.json"
                    run("trivy", "image", "--quiet", "--format", form, "--output", str(at), image)
                    made.append(sbom_diff.read(str(at), at.read_text()))
                r = sbom_diff.report(made[0], made[1])
                back = sbom_diff.report(made[1], made[0])
                same = sbom_diff.report(made[1], made[1])
            eco = {"dpkg": "deb"}.get(kind, kind)
            got = {k: {own(p["name"]) for p in rows if p["name"].startswith(f"{eco} ")}
                   for k, rows in r["packages"].items()}  # fmt: skip
            told = f"{title} as {form}"
            wrong_ones = sorted(got["added"] ^ added), sorted(got["removed"] ^ removed)
            expect(f"{told}: added and removed", (got["added"], got["removed"]) == (added, removed),
                   f"{wrong_ones}; {len(added)} and {len(removed)}")  # fmt: skip
            changed = got["newer"] | got["older"] | got["changed"]
            # Every pair is of one release line, so all that changed is newer, and older the other way round.
            expect(f"{told}: other versions", changed == other == got["newer"],
                   f"{sorted(changed ^ other)}; {len(got['newer'])} newer, {len(got['older'])} older")  # fmt: skip
            versions = {own(p["name"]): (p["before"], p["after"]) for p in r["packages"]["newer"]}
            wrong = [n for n in changed & other if versions.get(n) != tuple(", ".join(sorted(t[n])) for t in truth)]
            expect(f"{told}: the versions themselves", not wrong, [(n, versions.get(n)) for n in wrong[:5]])
            if kind == "dpkg":
                pairs = [(n, *(sorted(t[n]) for t in truth)) for n in changed & other]
                wrong = [n for n, x, y in pairs if len(x) == len(y) == 1 and not later(y[0], x[0])]
                expect(f"{told}: the order", not wrong, wrong)
            said = [x.get("title") or x["what"] for x in (*r["findings"], *r["notDetermined"])]
            expect(f"{told}: an ordinary release is fine", r["verdict"] == "ok" and not said, said)
            older = {own(p["name"]) for p in back["packages"]["older"] if p["name"].startswith(f"{eco} ")}
            expect(f"{told}: the other way round", older == other and back["verdict"] == "at-risk",
                   f"{sorted(older ^ other)}; {[f['title'] for f in back['findings']]}")  # fmt: skip
            expect(f"{told}: with itself", same["verdict"] == "ok" and not any(same["packages"].values()),
                   same["packages"])  # fmt: skip
    npm()
    return 1 if failed else 0


def npm() -> None:
    """npm keeps several versions of one package beside each other. It says itself which are there."""
    said = {}
    for name, wants in (("one", {"debug": "4.3.4"}), ("two", {"debug": "4.3.5", "express": "4.18.2"}),
                        ("back", {"debug": "4.3.3", "express": "4.18.2"})):  # fmt: skip
        with tempfile.TemporaryDirectory() as held:
            package = {"name": "shop", "version": "1.0.0", "dependencies": wants}
            (Path(held) / "package.json").write_text(json.dumps(package))
            run("npm", "--prefix", held, "install", "--package-lock-only", "--ignore-scripts")
            text = run("npm", "--prefix", held, "sbom", "--package-lock-only", "--sbom-format", "cyclonedx")
            lock = json.loads((Path(held) / "package-lock.json").read_text())
        said[name] = sbom_diff.read(name, text)
        there = {v["version"] for k, v in lock["packages"].items() if k.endswith("node_modules/debug")}
        got = {i.version for i in said[name].items if i.name[2] == "debug"}
        expect(f"npm {name}: versions of debug", got == there, f"{sorted(got)} and {sorted(there)}")
    for pair, wanted in ((("one", "two"), "ok"), (("two", "back"), "at-risk")):
        r = sbom_diff.report(said[pair[0]], said[pair[1]])
        older = [f"{p['name']} {p['before']} -> {p['after']}" for p in r["packages"].get("older", [])]
        expect(f"npm {' to '.join(pair)}", r["verdict"] == wanted and len(older) == (wanted == "at-risk"),
               f"{r['verdict']}; older {older}; {[u['what'] for u in r['notDetermined']]}")  # fmt: skip


if __name__ == "__main__":
    sys.exit(main())
