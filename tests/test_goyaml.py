"""YAML read with the types kubectl and Kyverno give it, held to their reader's own answers (G655).

``tests/data/go_yaml_answers.json`` is what ``sigs.k8s.io/yaml`` v1.6.0 said of each document;
``scripts/yaml_parity.py`` writes it, and CI asks the reader again about made-up ones.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.goyaml import GoLoader, scalar
from kube_noob.yamlio import dump_documents, dump_yaml, load_documents

RECORD = json.loads((Path(__file__).parent / "data" / "go_yaml_answers.json").read_text(encoding="utf-8"))


def _floats(value: Any) -> Any:
    """What JSON does not tell apart: a whole number with a fraction of nothing, and one past what 64 bits hold."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return ("number", float(value) if abs(value) >= 2**63 or value != int(value) else int(value))
    if isinstance(value, dict):
        return {k: _floats(v) for k, v in value.items()}
    return [_floats(v) for v in value] if isinstance(value, list) else value


def test_every_recorded_document_is_read_as_kubectl_reads_it() -> None:
    read = refused = 0
    for doc, wanted, is_error in RECORD:
        if is_error:
            with pytest.raises(yaml.YAMLError):
                yaml.load(doc, Loader=GoLoader)  # noqa: S506
            refused += 1
            continue
        assert _floats(yaml.load(doc, Loader=GoLoader)) == _floats(wanted), doc  # noqa: S506
        read += 1
    assert read > 500 and refused > 100


@pytest.mark.parametrize(
    ("text", "value"),
    [("1e3", 1000.0), ("0o17", 15), ("017", 15), ("Y", True), ("off", False), ("1:30", "1:30"), ("=", "="), ("08", 8.0),
     ("1_000", 1000), ("2024-01-01", "2024-01-01"), (".5_0", 0.5), ("0b-1", -1), ("~", None), ("1e400", "1e400"),
     ("0x", "0x"), ("9" * 5000, "9" * 5000)],
)  # fmt: skip
def test_a_scalar_without_quotes(text: str, value: Any) -> None:
    assert scalar(text) == value and type(scalar(text)) is type(value)


def test_what_kube_noob_writes_is_read_by_kubectl_as_it_was_meant() -> None:
    # A text such as 1e3 or y is written without quotes by PyYAML, to which it is a text; kubectl then reads a number
    # or a truth value, and a ConfigMap's value or an annotation is refused or changed by it.
    texts = [d for d, _, _ in RECORD] + [
        "1e3",
        "0o17",
        "y",
        "N",
        "+.5",
        "1_0",
        "0b1",
        "abc",
        "",
        "a: b",
        "1:30",
        "é",
        "x\ny",
    ]
    given = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "data": {f"k{i}": t for i, t in enumerate(texts)},
        "y": 1,
        "1e3": 1,
    }
    given["numbers"] = [1, 1.5, True, None, 1000000]
    for written in (dump_yaml(given), dump_documents([given])):
        assert load_documents(written, as_kubectl=True)[0].data == given
        assert load_documents(written)[0].data == given
    assert dump_yaml({"a": "plain", "b": "v1.2.3", "c": 5}) == "a: plain\nb: v1.2.3\nc: 5\n"


@pytest.mark.parametrize(
    "doc", ["a: !!python/object/apply:os.system [echo]", "a: !!python/name:os.system ''", "? [a, b]\n: c"]
)
def test_nothing_is_built_but_plain_values(doc: str) -> None:
    with pytest.raises(yaml.YAMLError):
        yaml.load(doc, Loader=GoLoader)  # noqa: S506
