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
        try:
            load_documents(text)
        except KubeNoobError as exc:
            broken += 1
            assert not any(w in str(exc) for w in ("zqx", "wvk", "jjx")), text
    assert broken > 1000


def test_a_config_file_keeps_its_values(tmp_path: Path) -> None:
    from kube_noob.config import load_settings

    file = tmp_path / "config.yaml"
    file.write_text("token: hunter2: x\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid YAML") as told:
        load_settings(str(file))
    assert "hunter2" not in str(told.value)


def test_no_module_prints_an_error_of_the_parser_itself() -> None:
    """Whoever catches a YAMLError and says why uses `sanitize.yaml_problem`: the error's own text holds the line."""
    wrong = []
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.ExceptHandler) or node.name is None or node.type is None:
                continue
            if "YAMLError" not in ast.unparse(node.type) and "YAMLError" not in ast.unparse(node):
                continue
            safe = {
                id(arg)
                for call in ast.walk(node)
                if isinstance(call, ast.Call)
                and ast.unparse(call.func).split(".")[-1] in ("yaml_problem", "isinstance")
                for arg in call.args
            }
            for raised in ast.walk(node):
                if isinstance(raised, ast.Raise) and raised.cause is not None:
                    safe.add(id(raised.cause))
            used = [n for n in ast.walk(node) if isinstance(n, ast.Name) and n.id == node.name and id(n) not in safe]
            if used:
                wrong.append(f"{path.relative_to(SRC)}:{used[0].lineno}")
    assert wrong == []
