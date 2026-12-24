"""Public outages, rebuilt, and what kube-noob says of each (G639)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from kube_noob import impact, lab
from kube_noob.cli import main

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import accuracy_doc  # noqa: E402

NAMES = lab.names()


def test_there_are_some_and_each_is_in_the_readme_with_its_source() -> None:
    page = (ROOT / "examples" / "incidents" / "README.md").read_text(encoding="utf-8")
    assert len(NAMES) == 6
    for row in lab.listing():
        assert row["source"] in page and row["source"].startswith("https://"), row["name"]


@pytest.mark.parametrize("name", NAMES)
def test_the_answer_is_the_one_the_outage_calls_for(name: str) -> None:
    r = lab.run(name)
    assert r["asExpected"], (r["notSaid"], r["exit"], r["answer"])
    assert r["rebuilt"], "what is ours and not theirs is said"
    assert (r["sees"] == "all") == (not r["misses"]), "what it does not see is said"
    assert r["sameRuleOnRealClusters"] in accuracy_doc.WORDS, "the rule is held to a real cluster as well"


@pytest.mark.parametrize("name", NAMES)
def test_the_command_it_prints_gives_the_answer_it_prints(
    name: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import shlex

    r = lab.run(name)
    monkeypatch.chdir(ROOT / r["folder"])
    assert main(shlex.split(r["command"])[1:]) == r["exit"]
    said = capsys.readouterr().out
    for line in r["answer"].splitlines():
        assert line.strip() in said, line


def test_the_grafana_answer_goes_away_with_its_cause() -> None:
    """The rule fires on the default class and not on the story."""
    folder = ROOT / "examples" / "incidents" / "grafana-2019-priorities"
    held = list(yaml.safe_load_all((folder / "cluster.yaml").read_text(encoding="utf-8")))
    for o in held:
        if o["kind"] == "PriorityClass":
            o["globalDefault"] = False
    world = impact.FileWorld(yaml.safe_dump_all(held), complete=True)
    change = (folder / "change.yaml").read_text(encoding="utf-8")
    r = impact.plan(
        "kubectl apply -n customer -f change.yaml", lambda c: (world, c, "customer"), lambda names: [change]
    )
    assert not r["pushes"]


def test_a_namespace_counts_its_own_pods_only() -> None:
    said = lab.run("skyscanner-2021-namespaces")["answer"]
    assert re.findall(r"namespace (\w+) loses (\d+)", said) == [("flights", "4"), ("hotels", "4")]


def test_the_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["lab"]) == 0 and "grafana-2019-priorities" in capsys.readouterr().out
    assert main(["lab", "all"]) == 0 and "NOT THE ANSWER" not in capsys.readouterr().out
    assert main(["--format", "json", "lab", NAMES[0]]) == 0
    assert json.loads(capsys.readouterr().out)["incidents"][0]["asExpected"] is True
    assert main(["lab", "../../etc"]) == 2
