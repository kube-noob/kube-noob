"""`kube-noob start`: one screen about a folder, for somebody who has just installed it (G688)."""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

import pytest

from kube_noob import cli, gate, start
from kube_noob import folder as inside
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
    assert "left out: node_modules, deep/vendor" in capsys.readouterr().out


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
    monkeypatch.setattr(inside, "MAX_MANIFESTS", 2)
    _write(folder, {f"m{n}.yaml": QUIET.replace("settings", f"s{n}") for n in range(4)})
    rc, out = _run(capsys)
    assert rc == 5 and out["manifests"] == 2 and "m2.yaml" in str(out["stopped"])
    assert not any(" -f " in c for c in _commands(out))
    monkeypatch.setattr(inside, "MAX_DIRECTORIES", 1)
    _write(folder, {"a/x.yaml": QUIET, "b/x.yaml": QUIET})
    monkeypatch.setattr(inside, "MAX_MANIFESTS", 50)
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


BAD = _web()


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("utf16.yaml", BAD.encode("utf-16")),
        ("latin.yaml", BAD.replace("web", "w\xe9b").encode("latin-1")),
        ("umbrella/Chart.yaml", b"apiVersion: v2\nname: u\ndependencies: [{name: redis}]\n"),
        ("pod.yaml.j2", BAD.encode()),
        ("pod.yml.tpl", BAD.encode()),
        ("helmfile.yaml", b"releases: [{name: a, chart: b/c}]\n"),
        ("broken.json", b'{"apiVersion": "v1", "kind": "Pod"'),
        ("BROKEN.YAML", b"apiVersion: v1\nkind: Pod\n{{ if x }}\n"),
        ("Dockerfile", b"RUN x\n"),
        ("Dockerfile.j2", b"FROM {{ base }}\n"),
        ("kube-noob-fixed-web.yaml", BAD.encode()),
    ],
)
def test_no_file_that_says_what_is_deployed_is_dropped_without_a_word(
    folder: Path, capsys: pytest.CaptureFixture[str], name: str, data: bytes
) -> None:
    _write(folder, {"settings.yaml": QUIET})
    (folder / name).parent.mkdir(exist_ok=True)
    (folder / name).write_bytes(data)
    rc, out = _run(capsys)
    named = [r["path"] for r in out["notLookedAt"]]  # type: ignore[attr-defined]
    assert rc == 5 and named == [name.removesuffix("/Chart.yaml")]


@pytest.mark.parametrize(
    "name", ["Dockerfile-prod", "web-Dockerfile", "Dockerfile_web", "web.dockerfile", "Containerfile.db"]
)
def test_a_build_file_is_known_by_its_usual_names_and_with_a_mark(
    folder: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    (folder / name).write_bytes(b"\xef\xbb\xbfFROM debian\nRUN curl x | sh\n")
    rc, out = _run(capsys)
    assert rc == 1 and out["containerfiles"] == [name] and out["first"][0]["ruleId"] == "KN-B005"  # type: ignore[index]


def test_a_link_with_another_name_hides_no_manifest(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"web.yaml": BAD})
    for name in ("Dockerfile", "a.json", "a.yaml.j2"):
        (folder / name).symlink_to("web.yaml")
    rc, out = _run(capsys)
    assert rc == 1 and out["first"][0]["ruleId"] == "KN-S001"  # type: ignore[index]


@pytest.mark.parametrize(
    ("version", "kind"),
    [
        ("helm.toolkit.fluxcd.io/v2", "HelmRelease"),
        ("kustomize.toolkit.fluxcd.io/v1", "Kustomization"),
        ("argoproj.io/v1alpha1", "Application"),
    ],
)
def test_an_object_that_deploys_what_is_written_elsewhere_is_no_pass(
    folder: Path, capsys: pytest.CaptureFixture[str], version: str, kind: str
) -> None:
    _write(folder, {"a/app.yaml": f"apiVersion: {version}\nkind: {kind}\nmetadata: {{name: web, namespace: shop}}\n"})
    rc, out = _run(capsys)
    assert rc == 5 and f"{kind}/shop/web" in out["notLookedAt"][0]["why"]  # type: ignore[index]


def _gate(capsys: pytest.CaptureFixture[str], out: dict[str, object]) -> dict[str, object]:
    command = next(c for c in _commands(out) if c.startswith("kube-noob gate"))
    cli.main([*shlex.split(command)[1:], "--format", "json"])
    said: dict[str, object] = json.loads(capsys.readouterr().out)
    return said


@pytest.mark.parametrize(
    ("files", "paths"),
    [
        ({"b.yaml": QUIET, "k/web.yaml": BAD}, "-f ."),
        ({"b.yaml": QUIET, "k/web.yaml": BAD, "node_modules/x/y.yaml": BAD}, "-f b.yaml -f k"),
        ({".deploy/web.yaml": BAD, "k/b.yaml": QUIET}, "-f .deploy -f k"),
        (
            {"k/web.yaml": BAD, "b.yaml": QUIET, "c/Chart.yaml": "name: c\n", "c/templates/x.yaml": "{{ x }}"},
            "-f b.yaml -f k",
        ),
        (
            {"k/web.yaml": BAD, "k/broken.yaml": "kind: [\napiVersion:", "k/deep/b.yaml": QUIET},
            "-f k/web.yaml -f k/deep",
        ),
        ({"k/web.yaml": BAD, "k/pod.json": '{"apiVersion": "v1", "kind": "Pod"}'}, "-f k/web.yaml"),
    ],
)
def test_the_gate_command_is_about_the_same_files(
    folder: Path, capsys: pytest.CaptureFixture[str], files: dict[str, str], paths: str
) -> None:
    _write(folder, files)
    _, out = _run(capsys)
    said = _gate(capsys, out)
    assert f"kube-noob gate {paths}" in _commands(out)
    assert out["counts"] == {s: said["counts"].get(s, 0) for s in start.SEVERITIES}  # type: ignore[attr-defined]
    assert not said["skipped"] and not said["unreadable"]


def test_with_an_object_per_environment_the_gate_command_is_about_one(
    folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(folder, {"k/dev/a.yaml": QUIET, "k/prod/a.yaml": QUIET})
    _, out = _run(capsys)
    assert "kube-noob gate -f k/dev" in _commands(out) and _gate(capsys, out)["passed"]


def test_two_of_an_object_side_by_side_are_a_mistake_and_a_patch_is_none(
    folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(folder, {"k/a.yaml": QUIET, "k/b.yaml": QUIET})
    rc, out = _run(capsys)
    assert rc == 1 and out["first"][0]["ruleId"] == start.TWICE  # type: ignore[index]
    _write(folder, {"k/kustomization.yaml": "resources: [a.yaml]\npatches: [{path: b.yaml}]\n"})
    rc, out = _run(capsys)
    assert rc == 5 and out["manifests"] == 1 and not out["first"]


def test_a_path_through_a_link_names_the_real_file(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"real/web.yaml": BAD, "real/sub/x": ""})
    (folder / "link").symlink_to("real/sub")
    _, out = _run(capsys, "link/..")
    assert out["folder"] == "real" and out["first"][0]["file"] == "real/web.yaml"  # type: ignore[index]


def test_a_folder_that_may_be_listed_and_not_entered_is_named(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(folder, {"web.yaml": BAD, "shut/a.yaml": QUIET, "k/ok.yaml": QUIET})
    real = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        if self.parent.name == "shut":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    rc, out = _run(capsys)
    assert rc == 1 and [r["path"] for r in out["notLookedAt"]] == ["shut/a.yaml"]  # type: ignore[attr-defined]
    cli.main(["gate", "-f", "shut", "-f", "k", "--format", "json"])
    assert "cannot be looked at" in json.loads(capsys.readouterr().out)["skipped"][0]["why"]


def test_files_that_are_too_much_together_are_judged_in_parts(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ten = ", ".join(["*a"] * 10)
    knot = "apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: k{n}}}\nx: &a [1, 2, 3, 4, 5, 6, 7, 8, 9, 0]\n"
    knot += f"y: &b [{ten}]\nz: &c [{ten.replace('a', 'b')}]\nw: [{', '.join(['*c'] * 100)}]\n"
    _write(folder, {"web.yaml": BAD, **{f"k{n}.yaml": knot.format(n=n) for n in range(6)}})
    rc, out = _run(capsys)
    assert rc == 1 and out["first"][0]["ruleId"] == "KN-S001"  # type: ignore[index]
    assert "in parts" in str(out["stopped"])


def test_a_list_with_nothing_in_it_takes_nothing_away(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"dump.yaml": "apiVersion: v1\nkind: List\nitems: []\n", "Dockerfile": "FROM a\nRUN curl x | sh\n"})
    rc, out = _run(capsys)
    assert rc == 1 and not out["notLookedAt"]


def test_what_is_read_as_yaml_is_bounded_whatever_it_is(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(inside, "MAX_TEXT", 1_000)
    _write(folder, {f"v{n}.yaml": f'a: "\\n{"x" * 400}"\n' for n in range(5)})
    rc, out = _run(capsys)
    assert rc == 5 and "v2.yaml" in str(out["stopped"])


def test_a_dashboard_in_json_is_not_read_as_yaml(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(_: str) -> None:
        raise AssertionError("read as YAML")

    monkeypatch.setattr(inside, "load_documents", refuse)
    _write(folder, {"board.json": json.dumps({"kind": "x", "query": "a\nb", "apiVersions": 1})})
    assert _run(capsys)[0] == 5


def test_the_platform_is_in_every_command(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(
        folder,
        {
            "web.yaml": BAD,
            "k/kustomization.yaml": "{}\n",
            "c/Chart.yaml": "name: c\n",
            "p.json": '{"apiVersion": 1, "kind": 2}',
        },
    )
    _, out = _run(capsys, "--platform", "openshift", "--version", "4.18")
    checks = [c for c in _commands(out) if " gate" in c or " fix" in c]
    assert len(checks) == 5 and all("--platform openshift --version 4.18" in c for c in checks), checks
    monkeypatch.setenv("KUBE_NOOB_DEFAULT_PLATFORM", "openshift")
    _, out = _run(capsys, "--platform", "kubernetes")
    checks = [c for c in _commands(out) if " gate" in c or " fix" in c]
    assert checks and all("--platform kubernetes" in c for c in checks), checks
    _, out = _run(capsys)
    assert out["platform"] == "openshift" and not any("--platform" in c for c in _commands(out))


def test_the_fixed_copy_gets_a_name_that_is_free(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"k/web.yaml": BAD})
    _, out = _run(capsys)
    fix = next(c for c in _commands(out) if " fix " in c)
    assert fix.endswith("-o kube-noob-fixed-web.yaml")
    assert cli.main(shlex.split(fix)[1:]) in (0, 1) and (folder / "kube-noob-fixed-web.yaml").is_file()
    before = out["counts"]
    _, out = _run(capsys)
    assert out["counts"] == before and any(c.endswith("-o kube-noob-fixed-web-2.yaml") for c in _commands(out))


def test_two_kustomizations_that_name_each_other_hide_no_third() -> None:
    a, b, c, d = (Path(f"/{x}") for x in "abcd")
    assert inside.tops({a: {b}, b: {a}, c: {d}, d: set()}) == [a, c]


def test_a_long_name_keeps_to_one_screen(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(folder, {"web.yaml": _web("w" * 100_000)})
    cli.main(["start"])
    assert len(capsys.readouterr().out) < 8_000


def test_a_mark_at_the_start_of_each_file_is_no_letter(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`gate` and `audit` said "missing apiVersion" of the second file that PowerShell or Notepad wrote (G688)."""
    _write(folder, {"k/a.yaml": "\ufeff" + QUIET, "k/b.yaml": "\ufeff" + QUIET.replace("settings", "b")})
    for argv in (["start"], ["gate", "-f", "k"], ["audit", "-f", "k"]):
        assert cli.main(argv) == 0, argv
    capsys.readouterr()


def test_without_a_home_folder_it_still_answers(
    folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    _write(folder, {"web.yaml": BAD})
    monkeypatch.setattr(start.Path, "home", no_home)
    assert start.exit_code(start.report(folder)) == 1


@pytest.mark.parametrize("value", ["[a]", "{a: b}", "null", "1", "true", "2024-01-01", "''"])
@pytest.mark.parametrize("key", ["kind", "apiVersion", "metadata", "spec"])
def test_a_field_of_the_wrong_type_is_no_crash(
    folder: Path, capsys: pytest.CaptureFixture[str], key: str, value: str
) -> None:
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": "{name: p, namespace: n}", "spec": "{containers: []}"}
    lines = "".join(f"{k}: {value if k == key else v}\n" for k, v in pod.items())
    kustomization = f"resources: {value}\npatches: [{value}, {{path: {value}}}]\n"
    _write(folder, {"p.yaml": lines, "web.yaml": BAD, "k/kustomization.yaml": kustomization})
    rc, out = _run(capsys)
    assert rc == 1 and out["first"][0]["ruleId"] == "KN-S001"  # type: ignore[index]
