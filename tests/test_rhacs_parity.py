"""The policy engine and the admission policies held to recorded answers of StackRox and Kubernetes (G691, G692)."""

from __future__ import annotations

import gzip
import importlib.util
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from kube_noob import rhacs_enforce, vap
from kube_noob import rhacs_engine as eng

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data" / "rhacs"


@pytest.fixture(scope="module")
def parity() -> Any:
    spec = importlib.util.spec_from_file_location("rhacs_parity", ROOT / "scripts" / "rhacs_parity.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recorded(name: str) -> list[dict[str, Any]]:
    return list(json.loads(gzip.decompress((DATA / name).read_bytes())))


def test_the_engine_says_what_stackrox_said(parity: Any) -> None:
    count: Counter[str] = Counter()
    bad: list[Any] = []
    for i, row in enumerate(recorded("stackrox_answers.json.gz")):
        parity.compare_case(i, row["case"], row["answers"], count, bad)
    assert not bad, bad[:2]
    # Each kind of question was asked and answered both ways, so agreement is not that of silence.
    for kind in ("deploy", "process", "kube", "audit", "flow"):
        assert count[f"{kind} yes/yes"] and count[f"{kind} no/no"], (kind, count)
    assert count["refused"] and count["applies False"] and count["applies True"]
    assert count["deploy no/no"] > count["deploy no/undetermined"]


def test_the_admission_policies_refuse_what_the_api_server_refused(parity: Any) -> None:
    seen: Counter[bool] = Counter()
    for row in recorded("kubernetes_answers.json.gz"):
        made = rhacs_enforce.compile_policy(eng.read_policy(row["policy"]), action="Deny", now=parity.NOW)
        body, binding = made.documents
        assert body["spec"]["validations"][0]["expression"] == row["expression"], (
            "the text of the policy changed: record the API server's answers again (scripts/rhacs_parity.py)"
        )
        r = row["request"]
        connect = r["Operation"] == "CONNECT"
        meta = {"name": r["Name"], "namespace": r["Namespace"]["metadata"]["name"]}
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": meta}
        req = vap.Request(r["Object"], operation=r["Operation"], subresource=r["Sub"], namespace=r["Namespace"],
                          user=r["User"], parent=pod if connect else None)  # fmt: skip
        assert (vap.decide(body, [binding], req).outcome == "denied") is row["refused"], row["policy"]
        seen[row["refused"]] += 1
    assert min(seen[True], seen[False]) > 100
