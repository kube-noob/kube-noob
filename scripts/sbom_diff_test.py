"""Hold `kube-noob vuln sbom-diff` to real images and a real scanner (G667).

Usage (in CI, with docker and trivy): python scripts/sbom_diff_test.py

Trivy writes an SBOM of two versions of each image, in both formats. What the command says was added, removed, made
newer or older is held to what the package manager inside each image lists, and for Debian to how dpkg itself orders
versions.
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
            got = {k: {p["name"].partition(" ")[2] for p in rows if p["name"].startswith(f"{eco} ")}
                   for k, rows in r["packages"].items()}  # fmt: skip
            told = f"{title} as {form}"
            wrong_ones = sorted(got["added"] ^ added), sorted(got["removed"] ^ removed)
            expect(f"{told}: added and removed", (got["added"], got["removed"]) == (added, removed),
                   f"{wrong_ones}; {len(added)} and {len(removed)}")  # fmt: skip
            changed = got["newer"] | got["older"] | got["changed"]
            expect(f"{told}: other versions", changed == other and not got["changed"],
                   f"{sorted(changed ^ other)}; {len(got['newer'])} newer, {len(got['older'])} older")  # fmt: skip
            if kind == "dpkg":
                wrong = []
                for name in changed:
                    (x,), (y,) = truth[0][name], truth[1][name]
                    order = [shutil.which("dpkg") or "dpkg", "--compare-versions", y, "gt", x]
                    newer = subprocess.run(order, check=False).returncode == 0
                    wrong += [name] if newer != (name in got["newer"]) else []
                expect(f"{told}: the order", not wrong, wrong)
            open_ = [u["what"] for u in r["notDetermined"]]
            expect(f"{told}: nothing is left open", not open_, open_)
            expect(f"{told}: the other way round", bool(back["findings"]) and back["verdict"] == "at-risk",
                   json.dumps([f["title"] for f in back["findings"]]))  # fmt: skip
            expect(f"{told}: with itself", same["verdict"] == "ok" and not any(same["packages"].values()),
                   same["packages"])  # fmt: skip
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
