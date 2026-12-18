"""The four channels the owner chose on 2026-12-18 are prepared up to the owner's own submission step (G539).

GitHub Marketplace (the Action), Artifact Hub (the Helm chart), krew-index (the kubectl plugin) and the Claude
plugin directory (plugin/kube-noob-skills). Each listing is a step only the owner can take -- a checkbox on the
release page, a repository registered under their sign-in, a pull request under their CLA, a portal submission --
so what is held here is everything before that step: the files each channel reads, generated where they can be,
and checked by these tests so that the owner's step does not fail on something an agent could have caught.

Nothing here reaches a network. The release workflow's new step is run with a stub `gh`, the krew manifest is
validated against the fields krew's plugin manifest reference documents, and the directory plugin is checked
against what AGENTS.md says the directory accepts from an organization it has not Verified.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PY = sys.executable


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _workflow(name: str) -> dict[str, Any]:
    spec: dict[str, Any] = _yaml(ROOT / ".github" / "workflows" / name)
    return spec


ACTION = _yaml(ROOT / "action.yml")
STEPS: list[dict[str, Any]] = ACTION["runs"]["steps"]


# ============================================================================================================
# GitHub Marketplace: the Action
# ============================================================================================================

#: The colours the Marketplace's `branding.color` takes (GitHub's metadata syntax reference).
BRANDING_COLOURS = {"white", "black", "yellow", "blue", "green", "orange", "red", "purple", "gray-dark"}


def test_the_action_carries_every_field_the_marketplace_lists_it_by() -> None:
    for field in ("name", "description", "author"):
        assert isinstance(ACTION.get(field), str) and ACTION[field].strip(), f"action.yml has no {field}"
    assert len(ACTION["description"]) <= 300, "the Marketplace card cuts a longer description"
    branding = ACTION["branding"]
    assert isinstance(branding.get("icon"), str) and branding["icon"]
    assert branding.get("color") in BRANDING_COLOURS


def test_the_action_leaves_the_callers_python_alone() -> None:
    """setup-python, as the action used it, put Python 3.12 first on PATH for every later step of the CALLER's job,
    and the install step added kube-noob's venv to GITHUB_PATH: a job that set up 3.10 before this action ran its
    own tests on 3.12 afterwards, with kube-noob's dependencies importable. Nothing may leak into the caller's job."""
    setup = next(s for s in STEPS if str(s.get("uses", "")).startswith("actions/setup-python@"))
    assert setup.get("with", {}).get("update-environment") is False, "setup-python must not rewrite the caller's PATH"
    assert setup.get("id"), "its python-path output is how the venv is made"
    for step in STEPS:
        run = str(step.get("run", ""))
        assert "GITHUB_PATH" not in run and "GITHUB_ENV" not in run, f"{step.get('name')} changes the caller's job"
        assert not re.search(r"(?m)^\s*(python3?|pip3?) ", run), f"{step.get('name')} runs the runner's own Python"
    install = next(s for s in STEPS if "requirements.lock" in str(s.get("run", "")))
    assert install["env"]["KN_PYTHON"] == f"${{{{ steps.{setup['id']}.outputs.python-path }}}}"
    assert '"$KN_PYTHON" -m venv "$KN_VENV"' in install["run"]
    gate = next(s for s in STEPS if s.get("id") == "gate")
    assert gate["run"].strip() == 'PATH="$KN_VENV/bin:$PATH" sh "$GITHUB_ACTION_PATH/scripts/ci/gate.sh"'
    assert gate["env"]["KN_VENV"] == install["env"]["KN_VENV"]


def test_the_html_report_is_an_input_and_is_uploaded_as_an_artifact() -> None:
    assert ACTION["inputs"]["html"]["default"] == "", "off unless asked: an upload the caller did not ask for"
    gate = next(s for s in STEPS if s.get("id") == "gate")
    assert gate["env"]["KN_HTML"] == "${{ inputs.html }}"
    upload = next(s for s in STEPS if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert "always()" in upload["if"] and "inputs.html != ''" in upload["if"], (
        "a failed gate is the run whose report a reviewer needs"
    )
    assert upload["with"]["path"] == "${{ inputs.html }}"
    assert upload["with"]["name"] == "${{ inputs.html-artifact }}"
    assert ACTION["inputs"]["html-artifact"]["default"]
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    pinned = re.search(r"actions/upload-artifact@([0-9a-f]{40})", release)
    assert pinned and upload["uses"].startswith(f"actions/upload-artifact@{pinned.group(1)}"), (
        "the same pin the repository's own workflows use, so dependabot moves them together"
    )


def test_sarif_upload_is_opt_in_and_pinned_like_the_codeql_actions_here() -> None:
    assert ACTION["inputs"]["upload-sarif"]["default"] == "false"
    upload = next(s for s in STEPS if "upload-sarif" in str(s.get("uses", "")))
    codeql = (ROOT / ".github/workflows/codeql.yml").read_text(encoding="utf-8")
    sha = re.search(r"github/codeql-action/analyze@([0-9a-f]{40})", codeql)
    assert sha and upload["uses"].startswith(f"github/codeql-action/upload-sarif@{sha.group(1)}")
    assert "inputs.upload-sarif == 'true'" in upload["if"] and "always()" in upload["if"]
    assert upload["with"]["sarif_file"] == "${{ inputs.sarif }}"


def test_every_step_the_action_uses_is_pinned_and_inputs_reach_scripts_only_through_env() -> None:
    for step in STEPS:
        if "uses" in step:
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]), step["uses"]
        assert "${{ inputs." not in str(step.get("run", "")), step.get("name")


# ----- the floating v0 tag ----------------------------------------------------------------------------------------

STUB_GH = r"""#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
case "$*" in
  "api repos/kube-noob/kube-noob/commits/$GITHUB_REF_NAME --jq .sha") printf '%s\n' "$STUB_TAG_COMMIT"; exit 0 ;;
  "api repos/kube-noob/kube-noob/git/ref/tags/v0") [ "$STUB_V0" = present ] && { echo '{}'; exit 0; }; exit 1 ;;
  "api -X "*) exit 0 ;;
esac
echo "stub gh: unexpected call: $*" >&2
exit 3
"""

SHA = "1" * 40


def _major_tag_job() -> dict[str, Any]:
    job: dict[str, Any] = _workflow("release.yml")["jobs"]["action-major-tag"]
    return job


def _run_major_tag(tmp_path: Path, ref: str, *, v0: str = "present", tag_commit: str = SHA) -> tuple[int, str, str]:
    job = _major_tag_job()
    step = next(s for s in job["steps"] if "git/refs" in str(s.get("run", "")))
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    (bindir / "gh").write_text(STUB_GH, encoding="utf-8")
    (bindir / "gh").chmod(0o755)
    log = tmp_path / "gh.log"
    log.write_text("", encoding="utf-8")
    bash = shutil.which("bash")
    assert bash
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "GITHUB_REF_NAME": ref,
        "GITHUB_REPOSITORY": "kube-noob/kube-noob",
        "GITHUB_SHA": SHA,
        "STUB_LOG": str(log),
        "STUB_V0": v0,
        "STUB_TAG_COMMIT": tag_commit,
        **{k: str(v) for k, v in (job.get("env") or {}).items()},
    }
    done = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return done.returncode, done.stdout + done.stderr, log.read_text(encoding="utf-8")


def _writes(log: str) -> list[str]:
    return [line for line in log.splitlines() if line.startswith("api -X ")]


def test_the_release_moves_v0_only_after_the_release_exists_and_holds_no_other_write() -> None:
    job = _major_tag_job()
    assert job["needs"] == "github-release" or job["needs"] == ["github-release"]
    assert job["if"] == "github.event_name == 'push'", "a dry run moves nothing"
    assert job["permissions"] == {"contents": "write"}
    assert job["env"]["MAJOR_TAG"] == "v0"
    assert isinstance(job.get("timeout-minutes"), int) and job["timeout-minutes"] <= 10
    spec = _workflow("release.yml")
    waiting = {name for name, other in spec["jobs"].items() if "action-major-tag" in (other.get("needs") or [])}
    assert waiting == {"deliverables"}, "only the ledger, which runs always() and publishes nothing, waits on the tag"


def test_a_release_moves_v0_to_its_own_commit(tmp_path: Path) -> None:
    code, out, log = _run_major_tag(tmp_path, "v0.15.0")
    assert code == 0, out
    assert _writes(log) == [f"api -X PATCH repos/kube-noob/kube-noob/git/refs/tags/v0 -f sha={SHA} -F force=true"]


def test_the_first_release_with_the_step_creates_v0_and_nothing_else(tmp_path: Path) -> None:
    code, out, log = _run_major_tag(tmp_path, "v0.15.0", v0="absent")
    assert code == 0, out
    assert _writes(log) == [f"api -X POST repos/kube-noob/kube-noob/git/refs -f ref=refs/tags/v0 -f sha={SHA}"]


@pytest.mark.parametrize("ref", ["v1.0.0", "v0.15.0-rc.1", "v0.15", "v00.1.2", "v0.15.0\nv1"])
def test_a_tag_that_is_not_a_v0_release_moves_nothing(tmp_path: Path, ref: str) -> None:
    code, out, log = _run_major_tag(tmp_path, ref)
    assert code != 0 and "::error" in out, out
    assert _writes(log) == []


def test_a_tag_whose_commit_is_not_this_runs_commit_moves_nothing(tmp_path: Path) -> None:
    code, out, log = _run_major_tag(tmp_path, "v0.15.0", tag_commit="2" * 40)
    assert code != 0 and "::error" in out, out
    assert _writes(log) == []


# ============================================================================================================
# Artifact Hub: the chart's annotations and the repository metadata
# ============================================================================================================

ah = _load("artifacthub_chart")
CHART = ROOT / "deploy" / "helm" / "kube-noob" / "Chart.yaml"


def _annotations() -> dict[str, str]:
    out: dict[str, str] = _yaml(CHART)["annotations"]
    return out


def test_the_chart_annotations_are_current() -> None:
    done = subprocess.run(
        [PY, str(SCRIPTS / "artifacthub_chart.py"), "--check"], check=False, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_chart_carries_every_artifact_hub_annotation_as_a_string() -> None:
    ann = _annotations()
    for key in (
        "artifacthub.io/license",
        "artifacthub.io/links",
        "artifacthub.io/changes",
        "artifacthub.io/containsSecurityUpdates",
        "artifacthub.io/images",
        "artifacthub.io/category",
    ):
        assert isinstance(ann.get(key), str), f"{key} is missing or not a string (Helm annotations are strings)"
    assert ann["artifacthub.io/license"] == "Apache-2.0"
    assert ann["artifacthub.io/category"] == "security"
    assert ann["artifacthub.io/containsSecurityUpdates"] in {"true", "false"}
    assert ann["charts.openshift.io/name"] == "kube-noob", "the OpenShift catalog's annotations are kept"


def test_the_links_are_https_and_named() -> None:
    links = yaml.safe_load(_annotations()["artifacthub.io/links"])
    assert links and all(set(link) == {"name", "url"} for link in links)
    assert all(link["url"].startswith("https://") for link in links)
    assert {"source", "support"} <= {link["name"] for link in links}


def test_the_images_list_names_the_image_the_chart_deploys_at_its_app_version() -> None:
    chart = _yaml(CHART)
    values = _yaml(CHART.parent / "values.yaml")
    images = yaml.safe_load(_annotations()["artifacthub.io/images"])
    assert images == [{"name": "kube-noob", "image": f"{values['image']['repository']}:{chart['appVersion']}"}]


def _section(text: str, version: str) -> str:
    m = re.search(rf"^## {re.escape(version)}\b.*?$(.*?)(?=^## |\Z)", text, re.M | re.S)
    assert m, f"no CHANGELOG section for {version}"
    return m.group(1)


def test_the_changes_are_the_lead_of_every_bullet_in_the_changelog_section_of_the_chart_version() -> None:
    chart = _yaml(CHART)
    section = _section((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), chart["version"])
    bullets = [b for b in section.splitlines() if b.startswith("- ")]
    changes = yaml.safe_load(_annotations()["artifacthub.io/changes"])
    assert len(changes) == len(bullets) > 0
    for bullet, change in zip(bullets, changes, strict=True):
        lead = re.match(r"- \*\*(.+?)\*\*", bullet)
        assert lead and change == lead.group(1).strip()


def test_security_updates_are_claimed_only_from_a_cve_or_advisory_in_the_section() -> None:
    assert ah.contains_security_updates("- **Bump.** Fixes CVE-2026-12345 in a dependency.") is True
    assert ah.contains_security_updates("- **x** GHSA-xvch-5gv4-984h") is True
    assert ah.contains_security_updates("- **A false pass in a security rule was fixed.**") is False


def _chart_root(tmp_path: Path) -> Path:
    for rel in ("deploy/helm/kube-noob/Chart.yaml", "deploy/helm/kube-noob/values.yaml", "CHANGELOG.md"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    return tmp_path


def test_a_changelog_edit_makes_the_check_fail_until_regenerated(tmp_path: Path) -> None:
    root = _chart_root(tmp_path)
    version = _yaml(root / "deploy/helm/kube-noob/Chart.yaml")["version"]
    log = root / "CHANGELOG.md"
    log.write_text(
        log.read_text(encoding="utf-8").replace(f"## {version} - ", f"## {version} - X\n\n- **A new entry.** y\n", 1),
        encoding="utf-8",
    )
    assert ah.main(["--check", "--root", str(root)]) == 1
    assert ah.main(["--root", str(root)]) == 0
    assert ah.main(["--check", "--root", str(root)]) == 0
    changes = yaml.safe_load(_yaml(root / "deploy/helm/kube-noob/Chart.yaml")["annotations"]["artifacthub.io/changes"])
    assert changes[0] == "A new entry."


def test_a_chart_version_with_no_changelog_section_is_refused(tmp_path: Path) -> None:
    root = _chart_root(tmp_path)
    chart = root / "deploy/helm/kube-noob/Chart.yaml"
    chart.write_text(re.sub(r"(?m)^version: \S+$", "version: 9.9.9", chart.read_text(encoding="utf-8")), "utf-8")
    assert ah.main(["--check", "--root", str(root)]) == 2


def test_the_version_bump_regenerates_the_annotations(tmp_path: Path) -> None:
    bv = _load("bump_version")
    root = _chart_root(tmp_path)
    for rel in bv.TARGETS:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)
    current = bv.current_version(root)
    major, minor, patch = (int(x) for x in current.split("."))
    new = f"{major}.{minor}.{patch + 1}"
    log = root / "CHANGELOG.md"
    log.write_text(
        log.read_text(encoding="utf-8").replace("## Unreleased\n\n", "## Unreleased\n\n- **Shipped next.** z\n\n", 1),
        encoding="utf-8",
    )
    bv.bump(root, new, "note")
    ann = _yaml(root / "deploy/helm/kube-noob/Chart.yaml")["annotations"]
    log_text = log.read_text(encoding="utf-8")
    bullets = [b for b in _section(log_text, new).splitlines() if b.startswith("- ")]
    changes = yaml.safe_load(ann["artifacthub.io/changes"])
    assert changes[0] == "Shipped next." and len(changes) == len(bullets)
    assert yaml.safe_load(ann["artifacthub.io/images"])[0]["image"].endswith(f":{new}")
    assert ah.main(["--check", "--root", str(root)]) == 0


REPO_META = ROOT / "deploy" / "helm" / "artifacthub-repo.yml"


def test_the_repository_metadata_file_holds_only_fields_artifact_hub_reads() -> None:
    meta = _yaml(REPO_META) or {}
    assert set(meta) <= {"repositoryID", "owners", "ignore"}
    assert "@" not in REPO_META.read_text(encoding="utf-8"), "no contact address is committed (PRIVACY.md)"


def test_operations_says_how_the_owner_registers_and_pushes_the_metadata() -> None:
    ops = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    pushed = re.search(r'helm push chart/\S+ "oci://ghcr\.io/\$\{OWNER\}/([\w./-]+)"', release)
    assert pushed
    target = f"ghcr.io/kube-noob/{pushed.group(1)}/kube-noob:artifacthub.io"
    assert f"oras push {target}" in ops, "the metadata goes to the chart's own OCI repository under tag artifacthub.io"
    assert "application/vnd.cncf.artifacthub.config.v1+yaml" in ops
    assert "(cd deploy/helm && oras push" in ops
    assert " artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml" in ops
    assert "grep -Eq '^repositoryID: [0-9a-f-]{36}$' deploy/helm/artifacthub-repo.yml &&" in ops, (
        "the push refuses a file whose ID is not set"
    )
    assert "oci://ghcr.io/kube-noob/charts/kube-noob" in ops and "artifacthub.io/control-panel" in ops


# ============================================================================================================
# krew-index
# ============================================================================================================

kip = _load("krew_index_pr")
km = _load("krew_manifest")


def test_the_manifest_for_this_release_meets_krews_documented_schema() -> None:
    doc = _yaml(ROOT / "krew" / "noob.yaml")
    assert kip.validate(doc, "noob.yaml") == []


@pytest.mark.parametrize(
    ("mutate", "complaint"),
    [
        (lambda d: d.pop("apiVersion"), "apiVersion"),
        (lambda d: d.update(kind="Plugins"), "kind"),
        (lambda d: d["metadata"].update(name="Noob"), "metadata.name"),
        (lambda d: d["spec"].pop("shortDescription"), "shortDescription"),
        (lambda d: d["spec"].update(version="0.14.0"), "spec.version"),
        (lambda d: d["spec"].update(colour="blue"), "colour"),
        (lambda d: d["spec"].update(platforms=[]), "platforms"),
        (lambda d: d["spec"]["platforms"][0].update(sha256="abc"), "sha256"),
        (lambda d: d["spec"]["platforms"][0].update(uri="http://example.com/a.tar.gz"), "uri"),
        (lambda d: d["spec"]["platforms"][0].pop("bin"), "bin"),
        (lambda d: d["spec"]["platforms"][0].pop("selector"), "selector"),
    ],
)
def test_a_manifest_krew_would_refuse_is_refused_here(mutate: Any, complaint: str) -> None:
    doc = _yaml(ROOT / "krew" / "noob.yaml")
    mutate(doc)
    problems = kip.validate(doc, "noob.yaml")
    assert problems and any(complaint in p for p in problems), problems


def test_the_file_name_must_be_the_plugin_name() -> None:
    doc = _yaml(ROOT / "krew" / "noob.yaml")
    assert any("file name" in p for p in kip.validate(doc, "kube-noob.yaml"))


def test_check_passes_on_this_tree() -> None:
    cmd = [PY, str(SCRIPTS / "krew_index_pr.py"), "--check"]
    done = subprocess.run(cmd, check=False, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_pr_for_this_release_is_the_committed_manifest_and_the_owners_commands(tmp_path: Path) -> None:
    version = km.version()
    code = kip.main([version, "--out", str(tmp_path)])
    assert code == 0
    written = tmp_path / "plugins" / "noob.yaml"
    assert written.read_text(encoding="utf-8") == (ROOT / "krew" / "noob.yaml").read_text(encoding="utf-8")


def test_the_printed_commands_fork_add_the_file_and_open_the_pr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    version = km.version()
    assert kip.main([version, "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "gh repo fork kubernetes-sigs/krew-index" in out
    assert f"cp {tmp_path / 'plugins' / 'noob.yaml'} plugins/noob.yaml" in out
    assert "git commit -s" in out
    assert "gh pr create --repo kubernetes-sigs/krew-index --base master" in out
    assert f"kubectl-noob-v{version}.tar.gz" in out and "sha256" in out
    assert "kubectl krew install --manifest=" in out, "the PR template asks for a local install first"


def test_another_version_needs_its_published_archive(tmp_path: Path) -> None:
    assert kip.main(["0.1.0", "--out", str(tmp_path)]) == 2, "the digest of another release is not knowable here"
    asset = tmp_path / "kubectl-noob-v0.1.0.tar.gz"
    asset.write_bytes(b"not the archive")
    assert kip.main(["0.1.0", "--asset", str(asset), "--out", str(tmp_path)]) == 1
    asset.write_bytes(km.archive("0.1.0"))
    assert kip.main(["0.1.0", "--asset", str(asset), "--out", str(tmp_path)]) == 0
    doc = _yaml(tmp_path / "plugins" / "noob.yaml")
    assert doc["spec"]["version"] == "v0.1.0"
    platform = doc["spec"]["platforms"][0]
    assert platform["sha256"] == hashlib.sha256(km.archive("0.1.0")).hexdigest()
    assert platform["uri"].endswith("/v0.1.0/kubectl-noob-v0.1.0.tar.gz")


def test_a_version_that_is_not_a_version_is_a_usage_error(tmp_path: Path) -> None:
    assert kip.main(["0.1", "--out", str(tmp_path)]) == 2
    assert kip.main(["0.1.0; rm -rf /", "--out", str(tmp_path)]) == 2


def test_the_krew_script_reads_nothing_from_a_network() -> None:
    source = (SCRIPTS / "krew_index_pr.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(import|from)\s+(urllib|http|socket|requests)", source, re.M)


def test_the_release_publishes_the_archive_the_manifest_names() -> None:
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert '--archive "assets/kubectl-noob-v$v.tar.gz"' in release
    assert "assets/*" in re.search(r"assets=\(([^)]+)\)", release).group(1)  # type: ignore[union-attr]


# ============================================================================================================
# The Claude plugin directory
# ============================================================================================================

ds = _load("directory_submission")
DIRECTORY = ROOT / "plugin" / "kube-noob-skills"
#: What AGENTS.md records the directory refusing from an organization it has not Verified, as file types.
ACCEPTED = {".md": "Markdown", ".json": "JSON", ".png": "image"}


def test_agents_md_still_says_what_this_test_holds_the_plugin_to() -> None:
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "Local MCP servers accepted only from Verified organizations" in agents
    assert "Files outside the allowed types accepted only" in agents


def test_the_directory_plugin_is_only_markdown_json_images_and_the_licence() -> None:
    for path in sorted(p for p in DIRECTORY.rglob("*") if p.is_file()):
        assert path.suffix.lower() in ACCEPTED or path.name == "LICENSE", path.relative_to(ROOT)


def test_the_directory_plugin_declares_no_local_server_and_no_hook() -> None:
    manifest = json.loads((DIRECTORY / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert not {"mcpServers", "hooks", "lspServers"} & set(manifest)
    assert not (DIRECTORY / ".mcp.json").exists() and not (DIRECTORY / "hooks").exists()


def test_the_submission_checklist_states_the_plugin_as_it_is() -> None:
    done = subprocess.run(
        [PY, str(SCRIPTS / "directory_submission.py"), "--check"], check=False, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stdout + done.stderr
    doc = (ROOT / "docs" / "claude-directory-submission.md").read_text(encoding="utf-8")
    files = sorted(p for p in DIRECTORY.rglob("*") if p.is_file())
    for path in files:
        rel = path.relative_to(DIRECTORY).as_posix()
        assert f"| `{rel}` | {path.stat().st_size:,} |" in doc, rel
    assert f"{len(files)} files" in doc
    assert "Local MCP server: **none**" in doc
    assert "plugin/kube-noob-skills" in doc and "Check for new commits" in doc


def test_a_file_the_directory_refuses_makes_the_checklist_refuse(tmp_path: Path) -> None:
    copy = tmp_path / "plugin" / "kube-noob-skills"
    shutil.copytree(DIRECTORY, copy)
    (tmp_path / "docs").mkdir()
    shutil.copy(ROOT / "docs" / "claude-directory-submission.md", tmp_path / "docs")
    assert ds.main(["--check", "--root", str(tmp_path)]) == 0
    (copy / "run.py").write_text("print(1)\n", encoding="utf-8")
    assert ds.main(["--root", str(tmp_path)]) == 1, "it does not write a checklist for a plugin the directory refuses"
    (copy / "run.py").unlink()
    (copy / ".mcp.json").write_text('{"mcpServers": {"k": {"command": "kube-noob"}}}', encoding="utf-8")
    assert ds.main(["--root", str(tmp_path)]) == 1
