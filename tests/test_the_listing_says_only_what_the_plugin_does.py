"""The directory's policy reads the plugin's own words against what the plugin ships.

Two checks on the same files refused 0.12.0 under DP_TAG_BOUNCE, one finding each run:

- 9de75e1, "Plugin text adds a server the plugin does not declare": the README and two skills told the user to
  install `kube-noob@kube-noob`, the full plugin, whose engine is a local MCP server. Only a Verified organization's
  plugin may bring a local server, so a step that adds one is refused even when it points at another plugin.
- 4ece61e, "A statement is missing or doesn't match": the README says the skills never turn on cluster access and
  that every command runs with the learning switch off, while kube-debugging handed the user a
  `--cluster-enabled` command and `learning profile` runs with the switch on. It also said the plugin is "Markdown
  and one image" while it ships a manifest and a licence too.

The files were the same both times, so each run picked a different one of these. Every one is refused here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LITE = ROOT / "plugin" / "kube-noob-skills"
TEXT_SUFFIXES = {".md", ".json", ".txt", ".yaml", ".yml"}

# A step that adds a plugin or a server this plugin does not declare.
_ADDS_A_SERVER = (
    "kube-noob@kube-noob",
    "full `kube-noob` plugin",
    "full kube-noob plugin",
    "as MCP tools",
    "claude mcp add",
    "mcpServers",
)
_NOT_OFFLINE_FLAGS = ("--cluster-enabled", "--web-enabled", "--live", "--online", "--allow-unauthenticated")


def _texts() -> list[Path]:
    return sorted(p for p in LITE.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_SUFFIXES)


def _fenced(text: str) -> list[str]:
    return re.findall(r"^```[^\n]*\n(.*?)^```", text, flags=re.M | re.S)


def test_no_text_adds_a_plugin_or_a_server_this_plugin_does_not_declare() -> None:
    bad = [
        f"{p.relative_to(LITE).as_posix()}:{n}: {needle}"
        for p in _texts()
        for n, line in enumerate(p.read_text().splitlines(), 1)
        for needle in _ADDS_A_SERVER
        if needle.lower() in line.lower()
    ]
    assert not bad, "the directory refuses a step that adds an undeclared server:\n" + "\n".join(bad)


def test_the_only_plugin_the_text_installs_is_this_one() -> None:
    bad = [
        f"{p.relative_to(LITE).as_posix()}:{n}: {line.strip()}"
        for p in _texts()
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if "/plugin install" in line and "kube-noob-skills@" not in line
    ]
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("flag", _NOT_OFFLINE_FLAGS)
def test_no_command_handed_to_anyone_turns_off_offline(flag: str) -> None:
    """The README says the skills never turn on cluster access, web lookups or model calls; a command the user is
    told to run is still a command the plugin hands out."""
    bad = [
        f"{p.relative_to(LITE).as_posix()}: {line.strip()}"
        for p in _texts()
        if p.suffix == ".md"
        for block in _fenced(p.read_text())
        for line in block.splitlines()
        if re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", line)
    ]
    assert not bad, "\n".join(bad)


def test_what_the_plugin_says_it_is_made_of_is_what_it_ships() -> None:
    kinds = {
        "markdown" if p.suffix == ".md" else p.name if not p.suffix else p.suffix
        for p in LITE.rglob("*")
        if p.is_file()
    }
    assert kinds == {"markdown", ".json", ".png", "LICENSE"}, kinds
    assert sum(1 for p in LITE.rglob("*.png")) == 1
    readme = (LITE / "README.md").read_text()
    manifest = json.loads((LITE / ".claude-plugin" / "plugin.json").read_text())["description"]
    for name, text in (("README.md", readme), ("plugin.json description", manifest)):
        low = text.lower()
        for part in ("markdown", "manifest", "licence", "icon"):
            assert part in low, f"{name} does not say the plugin ships a {part}"
    assert "markdown and one image" not in readme.lower()


def test_the_readme_names_the_one_command_that_runs_with_learning_on() -> None:
    """Every command runs with KUBE_NOOB_LEARNING_ENABLED=false except `learning profile`, which saves what the user
    asked to save; a README that says "every command" without the exception contradicts the skill that runs it."""
    readme = (LITE / "README.md").read_text()
    runs_with_learning_on = [
        p.relative_to(LITE).as_posix()
        for p in LITE.glob("skills/*/SKILL.md")
        if "runs without `KUBE_NOOB_LEARNING_ENABLED=false`" in p.read_text()
    ]
    assert runs_with_learning_on, "no skill names the exception any more; drop this test with it"
    sentence = re.search(r"Every command runs as.*?(?=\n- |\n\n|\Z)", readme, flags=re.S)
    assert sentence, "the README no longer says how commands run"
    assert "learning profile" in sentence.group(0), "the README's rule for how commands run omits `learning profile`"
