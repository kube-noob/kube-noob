#!/usr/bin/env python3
"""Hold kube-noob's predictions to the Kubernetes after the newest that CI covers, also before it is out (G681).

CI predicts what a change does, does it on real clusters of every supported version, and compares. This runs the same
suites on the version after them, from its first alpha on, so that what will be answered wrong there is known
before anybody runs it. The suites and the versions are read from .github/workflows/ci.yml: there is one list.

Usage: python scripts/next_kubernetes.py --versions                       (needs dl.k8s.io; prints a JSON list)
       python scripts/next_kubernetes.py --run predict-kind --image IMAGE (needs kind, kubectl, Docker and a cluster)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from kube_noob.yamlio import load_documents

CI = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
JOBS = ("predict-kind", "change-kind")
RELEASES = "https://dl.k8s.io/release/"
_VERSION = re.compile(r"v1\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?")
_ANSWER = re.compile(r"(ok  |FAIL) ([a-z][a-z0-9-]+): (.*)")


def _jobs() -> dict[str, Any]:
    (doc,) = load_documents(CI.read_text(encoding="utf-8"))
    held: dict[str, Any] = doc.data["jobs"]
    return held


def tested() -> int:
    """The newest minor version that CI covers."""
    rows = _jobs()[JOBS[0]]["strategy"]["matrix"]["include"]
    return max(int(str(r["k8s"]).split(".")[1]) for r in rows)


def suites(job: str) -> list[list[str]]:
    """The commands of a job that hold a prediction to a cluster."""
    runs = [str(s.get("run", "")) for s in _jobs()[job]["steps"]]
    return [shlex.split(r) for r in runs if re.match(r"python scripts/\w+_kind_test\.py\b", r)]


def _key(version: str) -> tuple[int, int, int, int]:
    m = _VERSION.fullmatch(version)
    if m is None:
        raise ValueError(f"not a version of Kubernetes: {version[:60]!r}")
    stage = {"alpha": 0, "beta": 1, "rc": 2, None: 3}[m[3]]
    return int(m[1]), int(m[2]), stage, int(m[4] or 0)


def newer(names: list[str], than: int) -> list[str]:
    """One version, the newest, of each minor version after ``than``. The first alpha is the version before it."""
    best: dict[int, str] = {}
    for name in names:
        minor, _, stage, n = _key(name)
        if minor > than and (stage, n) != (0, 0) and (minor not in best or _key(name) > _key(best[minor])):
            best[minor] = name
    return [best[m] for m in sorted(best)]


def published(than: int) -> list[str]:
    out = []
    for name in ("stable.txt", "latest.txt", f"latest-1.{than + 1}.txt"):
        try:
            with urllib.request.urlopen(RELEASES + name, timeout=30) as r:  # noqa: S310 - a fixed https address
                out.append(r.read(100).decode().strip())
        except urllib.error.HTTPError as exc:
            if exc.code != 404 or not name.startswith("latest-"):  # there may be no build of the next one yet
                raise
    return out


def answers(text: str) -> dict[str, str]:
    """What a suite said of each prediction: "" where it held, and otherwise why not."""
    found = [m for line in text.splitlines() if (m := _ANSWER.match(line))]
    return {m[2]: "" if m[1] == "ok  " else m[3] for m in found}


def run(job: str, image: str) -> dict[str, Any]:
    held: dict[str, str] = {}
    broken = []
    for command in suites(job):
        words = [image if w == "$NODE_IMAGE" else w for w in command]
        print(f"::group::{' '.join(words)}", flush=True)
        p = subprocess.run(
            [sys.executable, *words[1:]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
        )
        print(p.stdout + "::endgroup::", flush=True)
        said = answers(p.stdout)
        held |= said
        if p.returncode and not any(said.values()):  # it failed, and by no prediction
            broken.append(f"{words[1]}: {(p.stdout.strip().splitlines() or ['no output'])[-1][:300]}")
    return {"right": sorted(k for k, v in held.items() if not v), "wrong": {k: v for k, v in sorted(held.items()) if v},
            "broken": broken}  # fmt: skip


def summary(version: str, job: str, r: dict[str, Any]) -> str:
    lines = [f"### {job} on Kubernetes {version}", "",
             f"{len(r['right'])} predictions held, {len(r['wrong'])} did not, and {len(r['broken'])} suites could not "
             "be run to their end.", ""]  # fmt: skip
    lines += [f"- **{k}** did not hold: {v[:500]}" for k, v in r["wrong"].items()]
    lines += [f"- could not be run: {x}" for x in r["broken"]]
    return "\n".join([*lines, ""])


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--versions", action="store_true", help="print the versions after the newest that CI covers")
    what.add_argument("--run", choices=JOBS, help="run the suites of this job of ci.yml")
    parser.add_argument("--image", default="", help="the node image of the cluster, for suites that make their own")
    parser.add_argument("--version", default="", help="what to call the version in the summary")
    a = parser.parse_args()
    if a.versions:
        than = tested()
        print(json.dumps(newer(published(than), than)))
        return 0
    if not a.image:
        parser.error("--run needs --image")
    r = run(a.run, a.image)
    told = summary(a.version or a.image, a.run, r)
    print(told)
    if at := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(at).open("a", encoding="utf-8") as f:
            f.write(told + "\n")
    return 1 if r["wrong"] or r["broken"] or not r["right"] else 0


if __name__ == "__main__":
    sys.exit(main())
