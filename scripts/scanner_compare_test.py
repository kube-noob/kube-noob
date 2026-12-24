"""What `kube-noob vuln compare` says of real scans by Trivy and Grype (G621).

Usage (in CI, with both on the PATH): python scripts/scanner_compare_test.py IMAGE...

Each image is scanned with the two commands the documentation gives, and the comparison is held against what must be
true of any two honest scans of one image: both are read, both name vulnerabilities, they agree on at least half of what
the shorter one names, every difference has a reason, and a scanner agrees with itself in another format. What they
disagree about changes with their databases, so it is printed and not asserted.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

SCANS = {
    "trivy": ["trivy", "image", "--quiet", "--scanners", "vuln", "-f", "json", "--list-all-pkgs"],
    "grype": ["grype", "--quiet", "--by-cve", "-o", "cyclonedx-json"],
    "grype-json": ["grype", "--quiet", "--by-cve", "-o", "json"],
}


def scan(which: str, image: str, folder: Path) -> Path:
    out = folder / f"{which}.json"
    for attempt in range(3):
        with out.open("w") as f:
            done = subprocess.run(
                [*SCANS[which], image], stdout=f, stderr=subprocess.PIPE, text=True, timeout=400, check=False
            )
        if done.returncode == 0:
            return out
        print(f"{which} {image}, attempt {attempt + 1}: {done.stderr[-400:]}")
    raise SystemExit(f"::error title=scanner compare setup::{which} could not scan {image}")


def compare(*args: str | Path) -> tuple[int, dict[str, Any], str]:
    base = [sys.executable, "-m", "kube_noob", "vuln", "compare", *(str(x) for a in args for x in ("-r", a))]
    said = subprocess.run([*base, "--format", "json"], capture_output=True, text=True, timeout=300, check=False)
    text = subprocess.run(base, capture_output=True, text=True, timeout=300, check=False).stdout
    if not said.stdout:
        raise SystemExit(f"::error title=scanner compare::{said.returncode}: {said.stderr[-600:]}")
    return said.returncode, json.loads(said.stdout), text


def reasons(r: dict[str, Any]) -> dict[str, dict[str, int]]:
    out = {}
    for name, rows in r["only"].items():
        count: Counter[str] = Counter()
        for row in rows:
            count[row["reason"]] += len(row["ids"])
        out[name] = dict(count)
    return out


def main() -> int:
    bad = 0
    for image in sys.argv[1:]:
        title = image.rpartition("/")[2]
        with tempfile.TemporaryDirectory() as tmp:
            scans = {w: scan(w, image, Path(tmp)) for w in SCANS}
            code, r, text = compare(scans["trivy"], scans["grype"])
            print(text)
            meta = json.loads(scans["grype"].read_text())["metadata"]["component"]
            print(f"::notice title=what grype says it scanned::{json.dumps(meta)[:900]}")
            named = [x["ids"] for x in r["reports"]]
            wrong = []
            if min(named) == 0:
                wrong.append("one of them names nothing")
            if r["both"] * 2 < min(named):
                wrong.append("they agree on less than half of what the shorter one names")
            if code not in (0, 1):
                wrong.append(f"exit {code}: {'; '.join(r['notDetermined'])[:400] or 'a difference has no reason'}")
            itself, own = 0, {"only": {"cyclonedx": [], "grype": []}}
            if scans["grype-json"].stat().st_size < 60_000_000:  # more is refused, as any report is
                itself, own, _ = compare(scans["grype"], scans["grype-json"])
            if own["only"]["cyclonedx"] or own["only"]["grype"]:
                wrong.append(f"grype differs from itself (exit {itself}): {reasons(own)}, {str(own['only'])[:400]}")
            print(
                f"::{'error' if wrong else 'notice'} title=scanner compare {title}::exit {code}, "
                f"named {named}, both {r['both']}, {reasons(r)}, images "
                f"{[x['image'] for x in r['reports']]}; {'; '.join(wrong) or 'as expected'}".replace("\n", " ")
            )
            bad += bool(wrong)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
