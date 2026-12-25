"""A file that cannot be read is told by its line, never by what the line holds (G669)."""

from __future__ import annotations

import ast
import json
import random
from pathlib import Path

import pytest
import yaml

from kube_noob import sanitize
from kube_noob.cli import main
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.yamlio import load_documents

SRC = Path(__file__).resolve().parents[1] / "src" / "kube_noob"
HEAD = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: a\nstringData:\n"
BROKEN = {
    "a colon in the value": HEAD + "  k: hunter2: hunter2 : [\n",
    "an open quote": HEAD + '  k: "hunter2\n',
    "an alias": HEAD + "  k: *hunter2\n",
    "a tag": HEAD + "  k: !hunter2 x\n",
    "a tag with a quote": HEAD + "  k: !it%27s-hunter2 x\n",
    "a tag handle": HEAD + "  k: !hunter2!x y\n",
    "the same anchor twice": HEAD + "  k: &hunter2 x\n  l: &hunter2 y\n  m: *hunter3\n",
    "a tab": HEAD + "\t k: hunter2\n",
    "an escape": HEAD + '  k: "hunter2\\q"\n',
    "a percent sign": HEAD + "  k: x\n%hunter2\n",
    "no number": HEAD + "  k: !!int hunter2\n",
    "no float": HEAD + "  k: !!float hunter2\n",
    "no truth value": HEAD + "  k: !!bool hunter2\n",
    "no time": HEAD + "  k: !!timestamp hunter2\n",
    "no base64": HEAD + "  k: !!binary hunter2é\n",
    "JSON": '{"kind": "Secret", "stringData": {"k": "hunter2" "hunter2"}}',
    "a control character": HEAD + "  k: hunter2\x1b\n",
}


@pytest.mark.parametrize("text", BROKEN.values(), ids=BROKEN.keys())
@pytest.mark.parametrize("command", [["audit"], ["gate"], ["posture", "contain"]])
def test_no_command_prints_what_it_could_not_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str, command: list[str]
) -> None:
    file = tmp_path / "secret.yaml"
    file.write_text(text, encoding="utf-8")
    code = main([*command, "-f", str(file)])
    out = "".join(capsys.readouterr())
    assert code not in (0, 1), out
    assert "hunter" not in out


@pytest.mark.parametrize("text", BROKEN.values(), ids=BROKEN.keys())
def test_no_loader_raises_what_it_could_not_read(text: str) -> None:
    with pytest.raises(KubeNoobError) as told:
        load_documents(text)
    assert "hunter" not in str(told.value) and told.value.__cause__ is None
    # kubectl's own reading takes some of these for what they are, and then there is no error to look at.
    try:
        load_documents(text, as_kubectl=True)
    except KubeNoobError as exc:
        assert "hunter" not in str(exc) and exc.__cause__ is None
    for load in (sanitize.safe_load_bounded, sanitize.safe_load_all_bounded):
        with pytest.raises(yaml.YAMLError) as raised:
            load(text)
        assert "hunter" not in sanitize.yaml_problem(raised.value)


def test_the_line_is_told() -> None:
    with pytest.raises(KubeNoobError, match=r"mapping values are not allowed here \(line 6, column 13\)"):
        load_documents(BROKEN["a colon in the value"])
    with pytest.raises(KubeNoobError, match=r"expected ',' or '}', but got '<scalar>'"):
        load_documents(BROKEN["JSON"])
    with pytest.raises(KubeNoobError, match=r"found undefined alias \.\.\. \(line 6, column 6\)"):
        load_documents(BROKEN["an alias"])


def test_secrets_broken_at_random_stay_secret() -> None:
    """Values are made of words that stand nowhere else, and the text is damaged in one to four places."""
    r = random.Random(669)
    words = ["zqxj", "wvkq", "jjxw"]
    signs = list("\"'*&!%@`{}[]:,#|>-?\\\t\n ~=<") + ["!!int ", "!!float ", "!!bool ", "!!binary ", ": ", "- ", "\x07"]
    broken = 0
    for _ in range(4000):
        values = {f"k{i}": r.choice(["", *signs]) + "".join(r.choices(words, k=2)) for i in range(3)}
        doc = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "a"}, "stringData": values}
        text = json.dumps(doc) if r.random() < 0.3 else HEAD + "".join(f"  {k}: {v}\n" for k, v in values.items())
        for _ in range(r.randint(1, 4)):
            at = r.randrange(len(text))
            text = text[:at] + r.choice(signs) + text[at + r.randint(0, 1) :]
        for as_kubectl in (False, True):
            try:
                load_documents(text, as_kubectl=as_kubectl)
            except KubeNoobError as exc:
                broken += 1
                assert not any(w in str(exc) for w in ("zqx", "wvk", "jjx")), text
    assert broken > 2000


@pytest.mark.parametrize(
    "text", ["token: hunter2: x\n", "port: !!int hunter2\n", "port: !!bool hunter2\n", "offline: hunter2\n",
             "rhacs: {apiToken: hunter2}\n", "llm: {apiKeyEnv: hunter2}\n", "ci: {githubTokenEnv: hunter2}\n",
             "rhacs: {tokenEnv: hunter2}\n", "ci: {githubApiUrl: 'https://me:hunter2@api.github.com'}\n",
             "llm: {baseUrl: 'https:hunter2'}\n", "rhacs: {endpoint: 'hunter2'}\n"],
)  # fmt: skip
def test_a_config_file_keeps_its_values(tmp_path: Path, text: str) -> None:
    from kube_noob.config import load_settings

    file = tmp_path / "config.yaml"
    file.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=r"not valid YAML|Invalid kube-noob configuration") as told:
        load_settings(str(file))
    assert "hunter2" not in str(told.value) and told.value.__cause__ is None


@pytest.mark.parametrize("value", ["!!int hunter2", "!!int ''", "!!float ''", "2024-13-45", '"hunter\\UFFFFFFFF"'])
def test_a_value_that_does_not_fit_is_told_by_its_line(value: str) -> None:
    text = HEAD + f"  a: b\n  k: {value}\n"
    for load in (load_documents, sanitize.safe_load_bounded, sanitize.safe_load_all_bounded):
        with pytest.raises((KubeNoobError, yaml.YAMLError), match=r"\(line 7, column \d+\)") as told:
            load(text)
        assert "hunter" not in str(told.value)


POD = (
    "apiVersion: v1\nkind: Pod\nmetadata: {name: p, annotations: {reviewed: 2024-13-45}}\n"
    "spec: {containers: [{name: c, image: i, securityContext: {privileged: true}}]}\n"
)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (".pod.yaml", POD),
        (".ci/pod.yaml", POD),
        (".pod.yaml", POD + "---\na: b: c\n"),
        (".pod.yaml", POD.replace("2024-13-45", "=") + "---\nx: y\n"),
        (".pod.yaml", POD.replace("2024-13-45", "!foo x")),
        (".pod.yaml", POD.replace("apiVersion", "apiversion")),
        (".pod.yaml", "x: &b {apiVersion: v1, kind: Pod}\n<<: [*b]\nmetadata: {name: 2024-13-45}\n"),
    ],
)
def test_a_manifest_that_is_only_partly_readable_is_no_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, text: str
) -> None:
    """PyYAML reads `2024-13-45` as a date and stops; kubectl reads a text and applies the file."""
    (tmp_path / "ok.yaml").write_text("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n", encoding="utf-8")
    pod = tmp_path / name
    pod.parent.mkdir(exist_ok=True)
    pod.write_text(text, encoding="utf-8")
    code = main(["gate", "-f", str(tmp_path)])
    assert code == 5 and Path(name).name in "".join(capsys.readouterr())


def test_a_message_quotes_a_token_and_no_tag() -> None:
    for tag in ("%3Chunter%3E", "%27hunter2%22", "%3Cscalar%3Ehunter"):
        with pytest.raises(yaml.YAMLError, match=r"could not determine a constructor for the tag \.\.\.") as told:
            sanitize.safe_load_bounded(f"k: !<{tag}> x\n")
        assert "hunter" not in str(told.value)


@pytest.mark.parametrize(
    "text",
    [
        "stringData: {pin: 48151623}", "stringData: [pin=48151623]", "stringData: 48151623", "data: {pin: 48151623}",
        "immutable: x48151623",
    ],
)  # fmt: skip
def test_a_finding_about_a_secret_names_no_value(tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str) -> None:
    file = tmp_path / "secret.yaml"
    file.write_text(f"apiVersion: v1\nkind: Secret\nmetadata: {{name: a, namespace: b}}\n{text}\n", encoding="utf-8")
    for form in ([], ["--format", "json"]):
        main([*form, "audit", "-f", str(file)])
        out = "".join(capsys.readouterr())
        assert "KN-V007" in out and "48151623" not in out


def test_a_variable_with_a_number_names_no_value(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = tmp_path / "pod.yaml"
    file.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"
        "spec: {containers: [{name: c, image: i, env: [{name: PIN, value: 48151623}]}]}\n", encoding="utf-8",
    )  # fmt: skip
    main(["audit", "-f", str(file)])
    out = "".join(capsys.readouterr())
    assert "a number is not of type 'string'" in out and "48151623" not in out


def test_a_template_in_a_hidden_folder_is_no_manifest(tmp_path: Path) -> None:
    (tmp_path / "ok.yaml").write_text("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n", encoding="utf-8")
    (tmp_path / ".helm").mkdir()
    (tmp_path / ".helm" / "svc.yaml").write_text(
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Values.name }}\n", encoding="utf-8"
    )
    assert main(["gate", "-f", str(tmp_path)]) == 0


#: Files of kube-noob itself, and a reader that says only "not valid YAML"
OWN = {
    "demo.py", "signals/ceph.py", "signals/catalogue.py", "knowledge/store.py", "learn/tutor.py", "evals/selftest.py",
    "evals/reward.py", "mustgather/analyse.py", "containment/tripwires.py", "containment/observed.py", "yamlio.py",
    "sanitize.py",
    "goyaml.py",  # a loader that only yamlio.py starts
}  # fmt: skip


def test_only_the_bounded_loaders_read_what_somebody_gives() -> None:
    """An error of theirs holds nothing of the text, whoever catches and prints it."""
    calls = {"safe_load", "safe_load_all", "load", "load_all", "compose", "compose_all", "parse", "scan", "SafeLoader"}
    found = set()
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and node.attr in calls and ast.unparse(node.value) == "yaml":
                found.add(path.relative_to(SRC).as_posix())
            if isinstance(node, ast.ImportFrom) and node.module == "yaml":
                found.add(path.relative_to(SRC).as_posix())
    assert found - OWN == set()


@pytest.mark.parametrize("env", ["{PASSWORD: hunter2}", '["PASSWORD=hunter2"]', "PASSWORD=hunter2"])
def test_variables_in_the_wrong_shape_name_no_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], env: str
) -> None:
    file = tmp_path / "pod.yaml"
    file.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"
        f"spec: {{containers: [{{name: c, image: i, env: {env}}}]}}\n",
        encoding="utf-8",
    )
    main(["audit", "-f", str(file)])
    out = "".join(capsys.readouterr())
    assert "is not of type" in out and "hunter2" not in out
