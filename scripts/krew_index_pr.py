#!/usr/bin/env python3
"""Render the krew-index manifest for a release, check it against krew's schema, and print the owner's PR commands.

Opening the pull request against kubernetes-sigs/krew-index is the owner's step (krew/SUBMIT.md says why: their
CLA, someone else's repository). This script does everything before it, offline:

    python scripts/krew_index_pr.py 0.14.0                         this tree's release: plugins/noob.yaml as
                                                                   krew/noob.yaml has it, digest of the archive
                                                                   scripts/krew_manifest.py builds
    python scripts/krew_index_pr.py 0.13.0 --asset kubectl-noob-v0.13.0.tar.gz
                                                                   another release: its digest is only knowable
                                                                   from its published archive, so pass that; the
                                                                   archive must be the one this tree builds for it
    python scripts/krew_index_pr.py --check                        krew/noob.yaml is current and meets the schema

It writes `<out>/plugins/noob.yaml` (the path krew-index keeps it at), validates it against the fields krew's plugin
manifest reference documents (https://krew.sigs.k8s.io/docs/developer-guide/plugin-manifest/, the
`index.krew.dev`/`krew.googlecontainertools.github.com/v1alpha2` Plugin type), and prints the commands that fork
krew-index, add the file on a branch and open the pull request. It opens no connection and runs no command.

Exit 0 written (or current), 1 the manifest or the archive is wrong, 2 a usage error or a digest not knowable here.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shlex
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import krew_manifest

ROOT = krew_manifest.ROOT
API_VERSION = "krew.googlecontainertools.github.com/v1alpha2"
INDEX = "kubernetes-sigs/krew-index"
VERSION_RE = re.compile(r"\d+\.\d+\.\d+\Z")
NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
SEMVER_RE = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
SPEC_FIELDS = {"version", "homepage", "shortDescription", "description", "caveats", "platforms"}
SPEC_REQUIRED = {"version", "shortDescription", "platforms"}
PLATFORM_FIELDS = {"uri", "sha256", "bin", "files", "selector"}
PLATFORM_REQUIRED = {"uri", "sha256", "bin", "selector"}


def validate(doc: Any, filename: str) -> list[str]:
    """What krew's validate-krew-manifest would refuse, as far as the documented fields say. [] is valid."""
    if not isinstance(doc, dict):
        return ["the manifest is not a mapping"]
    problems: list[str] = []
    if doc.get("apiVersion") != API_VERSION:
        problems.append(f"apiVersion must be {API_VERSION}")
    if doc.get("kind") != "Plugin":
        problems.append("kind must be Plugin")
    extra = set(doc) - {"apiVersion", "kind", "metadata", "spec"}
    if extra:
        problems.append(f"unknown top-level fields: {sorted(extra)}")
    name = (doc.get("metadata") or {}).get("name") if isinstance(doc.get("metadata"), dict) else None
    if not isinstance(name, str) or not NAME_RE.match(name):
        problems.append("metadata.name must be lowercase words joined by hyphens")
    elif filename != f"{name}.yaml":
        problems.append(f"the file name must be the plugin name: {name}.yaml, not {filename}")
    elif name.startswith(("kube-", "kubernetes-")):
        problems.append("metadata.name must not start with kube- or kubernetes- (naming guide)")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return [*problems, "spec is missing"]
    for field in sorted(SPEC_REQUIRED - set(spec)):
        problems.append(f"spec.{field} is required")
    for field in sorted(set(spec) - SPEC_FIELDS):
        problems.append(f"unknown field spec.{field}")
    if "version" in spec and not (isinstance(spec["version"], str) and SEMVER_RE.match(spec["version"])):
        problems.append("spec.version must be a semantic version with a leading v")
    for field in ("homepage", "shortDescription", "description", "caveats"):
        if field in spec and not (isinstance(spec[field], str) and spec[field].strip()):
            problems.append(f"spec.{field} must be a non-empty string")
    if isinstance(spec.get("homepage"), str) and not spec["homepage"].startswith("https://"):
        problems.append("spec.homepage must be https")
    platforms = spec.get("platforms")
    if "platforms" in spec and (not isinstance(platforms, list) or not platforms):
        problems.append("spec.platforms must list at least one platform")
        platforms = []
    for n, platform in enumerate(platforms or []):
        where = f"spec.platforms[{n}]"
        if not isinstance(platform, dict):
            problems.append(f"{where} is not a mapping")
            continue
        for field in sorted(PLATFORM_REQUIRED - set(platform)):
            problems.append(f"{where}.{field} is required")
        for field in sorted(set(platform) - PLATFORM_FIELDS):
            problems.append(f"unknown field {where}.{field}")
        uri = platform.get("uri")
        if "uri" in platform and not (isinstance(uri, str) and uri.startswith("https://")):
            problems.append(f"{where}.uri must be an https URL")
        digest = platform.get("sha256")
        if "sha256" in platform and not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
            problems.append(f"{where}.sha256 must be 64 lowercase hex characters")
        binary = platform.get("bin")
        if "bin" in platform and not (isinstance(binary, str) and binary and "/" not in binary.lstrip("./")):
            problems.append(f"{where}.bin must name the executable")
        selector = platform.get("selector")
        if "selector" in platform and not (
            isinstance(selector, dict) and ({"matchLabels", "matchExpressions"} & set(selector))
        ):
            problems.append(f"{where}.selector must have matchLabels or matchExpressions")
    return problems


def render(version: str, asset: Path | None) -> str:
    """The manifest for `version`. Raises ValueError (exit 1) or LookupError (exit 2) with why."""
    text = krew_manifest.manifest(version).replace("{rules}", str(krew_manifest._rule_count()))
    built = hashlib.sha256(krew_manifest.archive(version)).hexdigest()
    if asset is not None:
        published = hashlib.sha256(asset.read_bytes()).hexdigest()
        if published != built:
            raise ValueError(
                f"{asset} has sha256 {published}, and the archive this tree builds for v{version} has {built}: "
                f"check out v{version} and run this there, so the manifest describes the archive that was published"
            )
    elif version != krew_manifest.version():
        raise LookupError(
            f"this tree is v{krew_manifest.version()}; the digest of v{version}'s archive is not knowable here. "
            f"Download it and pass --asset, or check out v{version}"
        )
    return text


def commands(version: str, manifest: Path) -> str:
    archive = f"kubectl-noob-v{version}.tar.gz"
    url = f"{krew_manifest.REPO}/releases/download/v{version}/{archive}"
    body = (
        "kube-noob: offline Kubernetes and OpenShift manifest audit, NetworkPolicy reachability and must-gather "
        "reader. No AI inside. Apache-2.0; the licence is in the archive. The plugin is a POSIX shell passthrough to "
        "the kube-noob CLI, with a pinned uvx fallback when kube-noob is not installed. Tested with kubectl krew "
        "install --manifest --archive against the release asset."
    )
    m = shlex.quote(str(manifest))
    return f"""
The owner's steps (krew/SUBMIT.md has the checks behind each):

# 1. the published archive is the one the manifest names, and carries the licence
curl -fsSLO {url}
echo "$(sed -n 's/^ *sha256: //p' {m})  {archive}" | sha256sum -c -
tar -tzf {archive} | grep -qx LICENSE && echo "LICENSE is in the archive"

# 2. install it locally, as the krew-index pull request template asks, then remove it
kubectl krew install --manifest={m} --archive={archive} && kubectl noob --version && kubectl krew uninstall noob

# 3. sign the Kubernetes CLA with the account that opens the PR, then fork, add the file and open the PR
gh repo fork {INDEX} --clone --default-branch-only -- krew-index-fork
cd krew-index-fork && git switch -c add-noob
cp {m} plugins/noob.yaml
git add plugins/noob.yaml && git commit -s -m "Add noob plugin"
git push -u origin add-noob
gh pr create --repo {INDEX} --base master --head "$(gh api user --jq .login):add-noob" \\
  --title "Add noob plugin" --body {shlex.quote(body)}

# 4. watch the "Validate plugin manifests" check; a digest failure means rerun step 1, never edit the file by hand
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("version", nargs="?", help="the released version, X.Y.Z")
    ap.add_argument("--asset", type=Path, help="the published kubectl-noob-vX.Y.Z.tar.gz, for another release")
    ap.add_argument("--out", type=Path, default=Path("krew-index-pr"), help="where plugins/noob.yaml is written")
    ap.add_argument("--check", action="store_true", help="krew/noob.yaml is current and meets krew's schema")
    a = ap.parse_args(argv)
    if a.check:
        committed = krew_manifest.MANIFEST.read_text(encoding="utf-8")
        problems = validate(yaml.safe_load(committed), krew_manifest.MANIFEST.name)
        if committed != render(krew_manifest.version(), None):
            problems.append("krew/noob.yaml is stale: run python scripts/krew_manifest.py")
        for p in problems:
            print(f"krew/noob.yaml: {p}", file=sys.stderr)
        if not problems:
            print(f"krew/noob.yaml meets krew's manifest schema and is current (v{krew_manifest.version()})")
        return 1 if problems else 0
    if not a.version or not VERSION_RE.match(a.version):
        print(f"krew_index_pr: give a released version as X.Y.Z, not {a.version!r}", file=sys.stderr)
        return 2
    if a.asset is not None and not a.asset.is_file():
        print(f"krew_index_pr: no such file: {a.asset}", file=sys.stderr)
        return 2
    try:
        text = render(a.version, a.asset)
    except LookupError as err:
        print(f"krew_index_pr: {err}", file=sys.stderr)
        return 2
    except ValueError as err:
        print(f"krew_index_pr: {err}", file=sys.stderr)
        return 1
    target = a.out / "plugins" / "noob.yaml"
    problems = validate(yaml.safe_load(text), target.name)
    if problems:
        for p in problems:
            print(f"krew_index_pr: {p}", file=sys.stderr)
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"wrote {target} for v{a.version}; it meets krew's manifest schema")
    print(commands(a.version, target.resolve()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
