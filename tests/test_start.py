"""`kube-noob start`: one screen about a folder, for somebody who has just installed it (G688)."""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

import pytest

from kube_noob import cli, gate, start
from tests.test_visible_everywhere import HOSTILE, _clean

WEB = """apiVersion: apps/v1
kind: Deployment
metadata: {{name: {name}, namespace: shop}}
spec:
  replicas: 2
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      containers:
        - name: web
          image: registry.example.com/web@sha256:{digest}
          securityContext: {{privileged: {privileged}}}
"""
QUIET = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings, namespace: shop}\ndata: {mode: fast}\n"


def _web(name: str = "web", privileged: str = "true") -> str:
    return WEB.format(name=name, digest="0" * 64, privileged=privileged)


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    return project


def _write(folder: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, object]]:
    rc = cli.main(["start", *argv, "--format", "json"])
    return rc, json.loads(capsys.readouterr().out)


def _commands(out: dict[str, object]) -> list[str]:
    rows = [*out["next"], *out["notLookedAt"]]  # type: ignore[misc]
    return [r["command"] for r in rows if r["command"]]


def test_the_worst_finding_is_named_with_its_file_and_line(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"k8s/web.yaml": _web(), "k8s/settings.yaml": QUIET})
    rc, out = _run(capsys)
    assert rc == 1 and out["answer"] == "findings" and out["manifests"] == 2
    top = out["first"][0]  # type: ignore[index]
    assert (top["ruleId"], top["file"], top["line"]) == ("KN-S001", "k8s/web.yaml", 13)
    assert cli.main(["start"]) == 1
    text = capsys.readouterr().out
    assert "k8s/web.yaml:13  Deployment/shop/web" in text and "nothing was changed, sent or run" in text


def test_it_says_what_the_gate_says(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"k8s/web.yaml": _web(), "k8s/api/api.yml": _web("api", "false"), "k8s/settings.yaml": QUIET})
    _, out = _run(capsys)
    cli.main(["gate", "-f", "k8s", "--format", "json"])
    said = json.loads(capsys.readouterr().out)
    assert out["counts"] == {s: said["counts"].get(s, 0) for s in start.SEVERITIES}


def test_every_command_it_prints_parses(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (Path(os.environ["HOME"]) / ".claude").mkdir()
    _write(
        folder,
        {
            "a folder/web.yaml": _web(),
            "Dockerfile": "FROM registry.example.com/base@sha256:" + "0" * 64 + "\nUSER 1000\n",
            "charts/web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 0.1.0\n",
            "charts/web/templates/web.yaml": "kind: {{ .Values.kind }}\n",
            "over/kustomization.yaml": "resources: [web.yaml]\n",
            "pod.json": '{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}}',
        },
    )
    _, out = _run(capsys)
    commands = _commands(out)
    parser = cli.build_parser()
    for command in commands:
        parser.parse_args(shlex.split(command.rpartition(" | ")[2])[1:])
    joined = "\n".join(commands)
    for wanted in (
        "--chart charts/web",
        "kubectl kustomize over |",
        "-f pod.json",
        "hook install",
        "'a folder/web.yaml'",
    ):
        assert wanted in joined, wanted


@pytest.mark.parametrize(
    ("files", "named"),
    [
        ({"c/Chart.yaml": "name: c\n", "c/templates/a.yaml": "kind: {{ .k }}\n"}, "c"),
        ({"k/kustomization.yaml": "resources: [settings.yaml]\n", "k/settings.yaml": QUIET}, "k"),
        ({"k/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"}, "k"),
        ({"broken.yaml": "apiVersion: v1\nkind: Pod\n  bad: [\n"}, "broken.yaml"),
        ({"typo.yaml": "apiversion: v1\nkind: Pod\n"}, "typo.yaml"),
        ({"pod.json": '{"apiVersion": "v1", "kind": "Pod"}'}, "pod.json"),
        ({"escaped.json": '{"apiVersion": "v1", "\\u006bind": "Pod"}'}, "escaped.json"),
        ({".deploy/pod.JSON": '{"apiVersion": "v1", "kind": "Pod"}'}, ".deploy/pod.JSON"),
    ],
)
def test_what_was_not_read_is_named_and_is_no_pass(
    folder: Path, capsys: pytest.CaptureFixture[str], files: dict[str, str], named: str
) -> None:
    _write(folder, {"settings.yaml": QUIET.replace("settings", "other"), **files})
    rc, out = _run(capsys)
    assert rc == 5 and out["answer"] == "undetermined"
    assert named in [r["path"] for r in out["notLookedAt"]]  # type: ignore[attr-defined]


def test_a_folder_with_nothing_serious_passes(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"settings.yaml": QUIET, "values.yaml": "a: 1\n", ".github/workflows/ci.yml": "on: push\n"})
    rc, out = _run(capsys)
    assert rc == 0 and out["answer"] == "nothing-serious" and not out["notLookedAt"]


def test_an_empty_folder_is_no_pass_and_points_at_an_example(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(capsys)
    assert rc == 5 and _commands(out) == ["kube-noob demo --list"]


def test_an_object_the_rules_do_not_read_is_no_pass(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rollout = _web(privileged="false").replace("apps/v1", "argoproj.io/v1alpha1").replace("Deployment", "Rollout")
    _write(folder, {"rollout.yaml": rollout})
    rc, out = _run(capsys)
    assert rc == 5 and out["notAudited"][0]["object"] == "Rollout/shop/web"  # type: ignore[index]


def test_what_is_deployed_comes_before_an_example(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    host = _web("agent", "false").replace("      containers:", "      hostPID: true\n      containers:")
    _write(folder, {"examples/web.yaml": _web(), "k8s/agent.yaml": host})
    _, out = _run(capsys)
    rows = [(f["file"], f["looksLikeAnExample"]) for f in out["first"]]  # type: ignore[attr-defined]
    assert rows[0] == ("k8s/agent.yaml", False) and ("examples/web.yaml", True) in rows
    _, out = _run(capsys, "examples")
    assert not out["first"][0]["looksLikeAnExample"]  # type: ignore[index]


def test_an_object_per_environment_is_not_a_duplicate_but_twice_in_a_file_is(
    folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(folder, {"dev/settings.yaml": QUIET, "prod/settings.yaml": QUIET})
    rc, out = _run(capsys)
    assert rc == 0 and out["objectsTwice"] == 1
    _write(folder, {"prod/settings.yaml": f"{QUIET}---\n{QUIET}"})
    rc, out = _run(capsys)
    assert rc == 1 and out["first"][0]["ruleId"] == start.TWICE  # type: ignore[index]


def test_code_of_others_is_left_out_and_named(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"settings.yaml": QUIET, "node_modules/x/web.yaml": _web(), "deep/vendor/web.yaml": _web()})
    rc, out = _run(capsys)
    assert rc == 0 and out["leftOut"] == ["deep/vendor", "node_modules"]
    cli.main(["start"])
    assert "left out: node_modules, vendor" in capsys.readouterr().out


def test_an_openshift_project_is_read_as_one_unless_told_otherwise(
    folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    route = (
        "apiVersion: route.openshift.io/v1\nkind: Route\nmetadata: {name: r, namespace: shop}\n"
        "spec: {to: {kind: Service, name: web}, tls: {termination: edge, insecureEdgeTerminationPolicy: Redirect}}\n"
    )
    _write(folder, {"examples/route.yaml": route, "settings.yaml": QUIET})
    _, out = _run(capsys)
    assert out["platform"] == "kubernetes"  # an example does not decide for the project
    _write(folder, {"route.yaml": route.replace("name: r,", "name: s,")})
    _, out = _run(capsys)
    assert out["platform"] == "openshift" and out["platformFrom"] == "route.yaml"
    assert any("gate --platform openshift" in c for c in _commands(out))
    _, out = _run(capsys, "--platform", "kubernetes")
    assert out["platform"] == "kubernetes" and "platformFrom" not in out


def test_a_folder_that_is_too_large_says_where_it_stopped(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(start, "MAX_MANIFESTS", 2)
    _write(folder, {f"m{n}.yaml": QUIET.replace("settings", f"s{n}") for n in range(4)})
    rc, out = _run(capsys)
    assert rc == 5 and out["manifests"] == 2 and "m2.yaml" in str(out["stopped"])
    assert not any(" -f " in c for c in _commands(out))
    monkeypatch.setattr(start, "MAX_DIRECTORIES", 1)
    _write(folder, {"a/x.yaml": QUIET, "b/x.yaml": QUIET})
    monkeypatch.setattr(start, "MAX_MANIFESTS", 50)
    rc, out = _run(capsys)
    assert rc == 5 and "folders" in str(out["stopped"])


def test_a_link_out_of_the_folder_is_not_followed(
    folder: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path / "outside", {"web.yaml": _web()})
    _write(folder, {"settings.yaml": QUIET})
    (folder / "more").symlink_to(tmp_path / "outside")
    rc, out = _run(capsys)
    assert rc == 5 and [r["path"] for r in out["notLookedAt"]] == ["more"]  # type: ignore[attr-defined]


def test_a_name_that_cannot_be_pasted_gets_no_command(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(
        folder,
        {
            "a\x1b]52;c;x\x07.json": '{"apiVersion": "v1", "kind": "Pod"}',
            "-f.json": '{"apiVersion": "v1", "kind": "Pod"}',
        },
    )
    _, out = _run(capsys)
    assert [c for c in _commands(out) if "-f " in c] == ["kube-noob gate -f ./-f.json"]
    cli.main(["start"])
    assert "\x1b" not in capsys.readouterr().out


def test_a_hostile_manifest_reaches_the_reader_through_the_boundary(
    folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = json.dumps(f"web{HOSTILE}")
    _write(folder, {"a.yaml": _web(bad), "b.yaml": _web(bad).replace("apps/v1", "apps.example.com/v1")})
    assert cli.main(["start"]) == 1
    text = capsys.readouterr().out
    assert _clean(text) and "KN-S001" in text and "not audited" in text


def test_the_agent_hook_is_proposed_until_it_is_there(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = Path(os.environ["HOME"])
    _write(folder, {"settings.yaml": QUIET})
    for agent in (".claude", ".codex"):
        (home / agent).mkdir()
    _, out = _run(capsys)
    assert "kube-noob hook install --write" in _commands(out)
    _write(home, {".claude/settings.json": '{"hooks": "kube-noob hook claude-code"}'})
    _, out = _run(capsys)
    assert "kube-noob hook install --codex --user --write" in _commands(out)
    _write(home, {".codex/hooks.json": '{"hooks": "kube-noob hook codex"}'})
    _, out = _run(capsys)
    assert not any("hook" in c for c in _commands(out))


def test_it_writes_nothing_and_starts_nothing(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("a program was started")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    _write(folder, {"web.yaml": _web(), "c/Chart.yaml": "name: c\n", "c/templates/a.yaml": "kind: {{ .k }}\n"})
    before = {p: p.stat().st_mtime_ns for p in folder.rglob("*")}
    assert _run(capsys)[0] == 1
    assert {p: p.stat().st_mtime_ns for p in folder.rglob("*")} == before


def test_a_file_in_place_of_a_folder_is_a_usage_error(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"web.yaml": _web()})
    assert cli.main(["start", "web.yaml"]) == 2 and cli.main(["start", "none"]) == 2
    assert "kube-noob audit -f FILE" in capsys.readouterr().err


def test_a_containerfile_that_cannot_be_read_is_no_pass(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"settings.yaml": QUIET, "Dockerfile": "from scratch\n" + "#\n" * 100_000})
    rc, out = _run(capsys)
    assert rc == 5 and [r["path"] for r in out["notLookedAt"]] == ["Dockerfile"]  # type: ignore[attr-defined]


def test_the_line_in_a_message_is_a_line_of_the_file(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """KN-V018 said the line of all the files read as one, in `gate` and in `audit` of a folder (G688)."""
    _write(folder, {"k/a.yaml": QUIET, "k/b.yaml": QUIET.replace("settings", "b") + "data: {mode: slow}\n"})
    for argv in (["gate", "-f", "k"], ["audit", "-f", "k"], ["start"]):
        cli.main([*argv, "--format", "json"])
        out = json.loads(capsys.readouterr().out)
        rows = [f for f in out.get("findings") or out["first"] if f["ruleId"] == "KN-V018"]
        assert [f["line"] for f in rows] == [5] and "line 5)" in rows[0]["message"], argv
    assert gate.local_message("x (second occurrence on line 9)", None, 3).endswith("line 9)")
