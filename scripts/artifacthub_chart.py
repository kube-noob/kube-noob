#!/usr/bin/env python3
"""Write the Artifact Hub annotations of deploy/helm/kube-noob/Chart.yaml from the repository's own sources.

Artifact Hub reads a Helm chart's listing from `artifacthub.io/*` annotations in Chart.yaml
(https://artifacthub.io/docs/topics/annotations/helm/). The ones that change with a release are generated here so
that they cannot drift from what they describe:

    artifacthub.io/changes                 the lead (the bold first sentence) of every bullet in the CHANGELOG
                                           section of the chart's version, in order
    artifacthub.io/containsSecurityUpdates "true" only when that section names a CVE or a GitHub advisory
    artifacthub.io/images                  values.yaml's image repository at the chart's appVersion (no digest)

The fixed ones (license, links, category) are written beside them, and every annotation that is not
`artifacthub.io/*` (the OpenShift catalog's) is kept as it is. scripts/bump_version.py calls this after it moves the
version, so a release's chart lists that release's changes.

    python scripts/artifacthub_chart.py           rewrite the annotations
    python scripts/artifacthub_chart.py --check   exit 1 when they are stale, 2 when they cannot be derived
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHART = Path("deploy/helm/kube-noob/Chart.yaml")
VALUES = Path("deploy/helm/kube-noob/values.yaml")
CHANGELOG = Path("CHANGELOG.md")
REPO = "https://github.com/kube-noob/kube-noob"
LINKS = (
    ("source", REPO),
    ("documentation", f"{REPO}/blob/main/deploy/helm/kube-noob/README.md"),
    ("support", f"{REPO}/issues"),
    ("website", "https://kube-noob.com"),
)
FIXED = (("artifacthub.io/license", "Apache-2.0"), ("artifacthub.io/category", "security"))
_ADVISORY = re.compile(r"\bCVE-\d{4}-\d{4,}\b|\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b")


class Underivable(ValueError):
    """A source the annotations are generated from could not be read."""


def contains_security_updates(section: str) -> bool:
    return bool(_ADVISORY.search(section))


def _top(text: str, key: str, what: Path) -> str:
    m = re.search(rf'^{key}:\s*"?([^"\s]+)"?\s*$', text, re.M)
    if not m:
        raise Underivable(f"{what}: no top-level `{key}:`")
    return m.group(1)


def section(changelog: str, version: str) -> str:
    m = re.search(rf"^## {re.escape(version)}(?: - [^\n]*)?\n(.*?)(?=^## |\Z)", changelog, re.M | re.S)
    if not m:
        raise Underivable(f"CHANGELOG.md has no `## {version}` section for the chart's version")
    return m.group(1)


def changes(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        if not line.startswith("- "):
            continue
        lead = re.match(r"- \*\*(.+?)\*\*", line)
        out.append(lead.group(1).strip() if lead else line[2:].split(". ")[0].strip()[:200])
    return out or ["No entry under this version in CHANGELOG.md."]


def _image_repository(values: str) -> str:
    # Line by line, not one backtracking regex: the top-level `image:` block, then its `repository:` key.
    inside = False
    for line in values.splitlines():
        if not inside:
            inside = line.rstrip() == "image:"
            continue
        if line and not line[0].isspace():
            break
        key, _, value = line.strip().partition(":")
        if key == "repository" and value.strip():
            return value.strip().split()[0]
    raise Underivable(f"{VALUES}: no image.repository")


def _block(items: list[str]) -> list[str]:
    return [f"    {item}" for item in items]


def render(root: Path) -> str:
    """Chart.yaml with its annotations block regenerated. Raises Underivable."""
    try:
        chart = (root / CHART).read_text(encoding="utf-8")
        values = (root / VALUES).read_text(encoding="utf-8")
        log = (root / CHANGELOG).read_text(encoding="utf-8")
    except OSError as err:
        raise Underivable(str(err)) from err
    version, app = _top(chart, "version", CHART), _top(chart, "appVersion", CHART)
    head, sep, tail = chart.partition("\nannotations:\n")
    if not sep:
        raise Underivable(f"{CHART}: no top-level `annotations:` block")
    kept, rest = [], tail.splitlines()
    for n, line in enumerate(rest):
        if line and not line.startswith(" "):
            raise Underivable(f"{CHART}: `annotations:` must be the last block (found {line!r} after it)")
        m = re.match(r"  ([\w./-]+):(.*)$", line)
        if m and m.group(1).split("/", 1)[0] != "artifacthub.io":
            if m.group(2).strip() in {"|", ">", "|-", ">-"}:
                raise Underivable(f"{CHART}:{n}: a multi-line annotation that is not artifacthub.io/* is not kept")
            kept.append(line)
    text = section(log, version)
    lines = ["annotations:"]
    lines += [f"  {k}: {v}" for k, v in FIXED]
    lines += ["  artifacthub.io/links: |"]
    lines += _block([item for name, url in LINKS for item in (f"- name: {name}", f"  url: {url}")])
    lines += ["  artifacthub.io/changes: |"]
    lines += _block([f"- {json.dumps(c, ensure_ascii=False)}" for c in changes(text)])
    lines += [f'  artifacthub.io/containsSecurityUpdates: "{str(contains_security_updates(text)).lower()}"']
    lines += ["  artifacthub.io/images: |"]
    lines += _block(["- name: kube-noob", f"  image: {_image_repository(values)}:{app}"])
    lines += kept
    return head + "\n" + "\n".join(lines) + "\n"


def write(root: Path) -> bool:
    """Rewrite the annotations; True when the file changed."""
    want = render(root)
    path = root / CHART
    if path.read_text(encoding="utf-8") == want:
        return False
    path.write_text(want, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 when the annotations are stale")
    ap.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        want = render(a.root)
    except Underivable as err:
        print(f"artifacthub_chart: {err}", file=sys.stderr)
        return 2
    path = a.root / CHART
    if a.check:
        if path.read_text(encoding="utf-8") != want:
            print(f"stale, run python scripts/artifacthub_chart.py: {CHART}", file=sys.stderr)
            return 1
        print(f"{CHART}: the Artifact Hub annotations are current")
        return 0
    path.write_text(want, encoding="utf-8")
    print(f"wrote the Artifact Hub annotations of {CHART}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
