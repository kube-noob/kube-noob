"""Every SARIF document kube-noob writes pairs `kind` with `level` as SARIF 2.1.0 and its exit code say (G520).

SARIF 2.1.0 §3.27.9 and §3.27.10: when a result's `kind` is present with a value other than `fail`, its `level`
shall be `none` if present. The audit's and the gate's coverage results -- an object not audited, a rule not
evaluated, a file not read -- were `kind: "review"` with `level: "note"` or `"warning"`, which a strict validator
rejects. The deeper half is what a consumer does with them: GitHub code scanning reads `level`, so a gate that exited
5 because a file could not be read uploaded a `warning` and a `note`, and the check that decides a pull request
stayed green on a run the command itself refused to call a pass. The containment export (G518) already wrote every
result as `kind: fail` with `properties.classification`; these tests hold every producer to that one rule:

- `kind` is absent or `fail`, or `level` is `none`;
- a result that says part of the input reached no verdict (`properties.classification: evidence-gap`) is `error`
  exactly when the exit code is non-zero because of it, and never `error` on a run that exited 0, so the check a
  consumer derives from the file agrees with the process. `--fail-on never` everywhere, so no finding moves the code;
- the document validates against the vendored OASIS schema.

The producers are counted, not remembered (review class 21): `test_every_sarif_producer_is_one_these_tests_run`
fails when a module that writes a SARIF log is not one of them.
"""

from __future__ import annotations

import copy
import io
import json
import os
import re
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import export, profile
from kube_noob.gate import NOT_AUDITED_RULE, NOT_EVALUATED_RULE, NOT_READ_RULE
from tests.test_a_file_nobody_read_is_not_a_pass import HARDENED_POD, REFUSED, UNPARSEABLE
from tests.test_absent_kinds import DEPLOYMENT, EXC_NOT_AUDITED
from tests.test_containment_sideways import ALL, BASE, RESTRICTED, _dep

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "tests" / "fixtures" / "sarif" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
DECLINED = ROOT / "tests" / "fixtures" / "control-plane" / "review6" / "q2-declined.yaml"
KNATIVE = (
    "apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata: {name: hello, namespace: prod}\n"
    "spec:\n  template:\n    spec:\n      containers:\n        - image: hello:latest\n"
)
PRIVILEGED = {"securityContext": {**RESTRICTED, "privileged": True}}
CONFIGMAP = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm, namespace: default}\ndata: {a: b}\n"
#: The rules whose results say "this part reached no verdict" rather than "this is wrong".
GAP_RULES = frozenset({NOT_AUDITED_RULE, NOT_EVALUATED_RULE, NOT_READ_RULE, "kube-noob/undetermined"})
Doc = dict[str, Any]


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)


def _main(argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue()


def _write(root: Path, **files: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name.replace("_yaml", ".yaml")).write_text(text, encoding="utf-8")
    return root


def _audit(tmp_path: Path, target: Path | str, *more: str) -> tuple[int, Doc]:
    rc, out = _main(["audit", "-f", str(target), "--fail-on", "never", "--format", "sarif", *more])
    return rc, json.loads(out)


def _gate(tmp_path: Path, target: Path | str, *more: str) -> tuple[int, Doc]:
    sarif = tmp_path / "gate.sarif"
    rc, _ = _main(["gate", "-f", str(target), "--fail-on", "never", "--sarif", str(sarif), "--quiet", *more])
    assert sarif.is_file(), f"the gate exited {rc} and wrote no SARIF"
    return rc, json.loads(sarif.read_text(encoding="utf-8"))


def _contain(tmp_path: Path, docs: list[Doc], accepted: frozenset[str]) -> tuple[int, Doc]:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy(docs)), encoding="utf-8")
    p = tmp_path / "profile.yaml"
    body = {
        "apiVersion": profile.API_VERSION,
        "kind": "ContainmentProfile",
        "spec": {"acceptedAssumptions": sorted(accepted)},
    }
    p.write_text(yaml.safe_dump(body), encoding="utf-8")
    rc, out = _main(["posture", "contain", "-f", str(m), "--profile", str(p), "--format", "sarif"])
    return rc, json.loads(out)


def _unread(tmp_path: Path) -> Path:
    return _write(tmp_path / "unread", pod_yaml=HARDENED_POD, broken_yaml=UNPARSEABLE)


def _refused(tmp_path: Path) -> Path:
    return _write(tmp_path / "refused", pod_yaml=HARDENED_POD, web_yaml=REFUSED)


def _knative(tmp_path: Path) -> list[str]:
    """A Knative Service no rule reads, beside an ExceptionList `notAudited:` entry that accepts it (G281)."""
    d = _write(tmp_path / "knative", v_yaml=KNATIVE + "---" + DEPLOYMENT, exc_yaml=EXC_NOT_AUDITED)
    return [str(d / "v.yaml"), "--exceptions", str(d / "exc.yaml")]


def _linked_out(tmp_path: Path) -> Path:
    """A link out of the directory: the walk declines to read it as a manifest, which forbids a verdict (G325)."""
    root = _write(tmp_path / "k8s", good_yaml=CONFIGMAP)
    _write(tmp_path / "outside", bad_yaml=REFUSED)
    os.symlink("../outside", root / "sub")
    return root


def _declined(tmp_path: Path) -> Path:
    return _write(tmp_path / "declined", declined_yaml=DECLINED.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Case:
    name: str
    run: Callable[[Path], tuple[int, Doc]]
    #: The exit code this input has always had: the documents follow it, the test does not choose it.
    exit_code: int
    #: Whether the input holds something that reached no verdict, so the document must carry a gap result.
    gap: bool


CASES = [
    # The negative controls first: a run that read everything exits 0 and must raise no error-level gap.
    Case("audit/clean", lambda t: _audit(t, _write(t / "c", pod_yaml=HARDENED_POD)), 0, gap=True),
    Case("audit/an object no rule read", lambda t: _audit(t, _refused(t)), 1, gap=True),
    Case("audit/an object an exception accepted", lambda t: _audit(t, *_knative(t)), 0, gap=True),
    Case("audit/a file not read, waived", lambda t: _audit(t, _unread(t), "--skip-unreadable"), 0, gap=True),
    Case("audit/a rule that declined", lambda t: _audit(t, _declined(t), "--platform", "kubernetes"), 1, gap=True),
    Case("gate/clean", lambda t: _gate(t, _write(t / "c", pod_yaml=HARDENED_POD)), 0, gap=True),
    Case("gate/a file not read", lambda t: _gate(t, _unread(t)), 5, gap=True),
    Case("gate/a file not read, waived", lambda t: _gate(t, _unread(t), "--skip-unreadable"), 0, gap=True),
    Case("gate/an object no rule read", lambda t: _gate(t, _refused(t)), 1, gap=True),
    Case("gate/an object an exception accepted", lambda t: _gate(t, *_knative(t)), 0, gap=True),
    Case("gate/a link out of the directory", lambda t: _gate(t, _linked_out(t)), 5, gap=True),
    Case("gate/a rule that declined", lambda t: _gate(t, _declined(t), "--platform", "kubernetes"), 1, gap=True),
    Case("contain/contained", lambda t: _contain(t, [_dep(), *BASE], ALL), 0, gap=False),
    Case("contain/undetermined", lambda t: _contain(t, [_dep(), *BASE], frozenset()), 5, gap=True),
    Case(
        "contain/a path out", lambda t: _contain(t, [_dep(), _dep("bad", container=PRIVILEGED), *BASE], ALL), 1, False
    ),
]


def _is_gap(result: Doc) -> bool:
    props = result.get("properties") or {}
    return result.get("ruleId") in GAP_RULES or props.get("classification") == export.EVIDENCE_GAP


def _results(doc: Doc) -> list[Doc]:
    return [r for run in doc["runs"] for r in run.get("results") or []]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_kind_and_level_are_a_pair_sarif_allows(case: Case, tmp_path: Path) -> None:
    """§3.27.9/§3.27.10: a `kind` other than `fail` goes with `level: none`, stated, never left to a default."""
    rc, doc = case.run(tmp_path)
    assert rc == case.exit_code, f"{case.name}: the fixture no longer exits {case.exit_code}"
    for r in _results(doc):
        kind = r.get("kind", "fail")
        assert kind == "fail" or r.get("level") == "none", (case.name, r.get("ruleId"), kind, r.get("level"))
    for run in doc["runs"]:
        for rule in run["tool"]["driver"].get("rules") or []:
            # GitHub code scanning accepts note, warning and error as a rule's default and nothing else.
            level = (rule.get("defaultConfiguration") or {}).get("level")
            assert level in {None, "note", "warning", "error"}, (case.name, rule["id"], level)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_the_level_of_a_gap_agrees_with_the_exit_code(case: Case, tmp_path: Path) -> None:
    """A run that exits non-zero because part of it reached no verdict carries that gap as an `error`, which is what
    a code-scanning check fails on; a run that exits 0 raises no gap as an `error`, so a waiver and a rule with no
    subject in the input do not turn every repository's check red. No finding moves the code: `--fail-on never`."""
    rc, doc = case.run(tmp_path)
    assert rc == case.exit_code, f"{case.name}: the fixture no longer exits {case.exit_code}"
    gaps = [r for r in _results(doc) if _is_gap(r)]
    if case.gap:
        assert gaps, f"{case.name}: something reached no verdict and the document does not say so"
    levels = sorted({str(r.get("level")) for r in gaps})
    if rc != 0 and case.gap:
        assert "error" in levels, f"{case.name}: exit {rc} and the gap results are only {levels}"
        assert any(r.get("kind", "fail") == "fail" and r.get("level") == "error" for r in gaps), case.name
        # Each gap nobody accepted is itself an error, not only the summary beside it: a consumer that keys on the
        # object's or the file's own alert must not read it as a note. The rules with no subject in the input are
        # scope and stay below error (`NOT_EVALUATED_RULE`); a declined rule is the undetermined result.
        open_gaps = [r for r in gaps if not (r.get("properties") or {}).get("acceptedBy")]
        assert all(r["level"] == "error" for r in open_gaps if r["ruleId"] != NOT_EVALUATED_RULE), [
            (r["ruleId"], r["level"]) for r in open_gaps
        ]
    if rc == 0:
        assert "error" not in levels, f"{case.name}: exit 0 and a gap at error: {levels}"
    for r in gaps:
        assert (r.get("properties") or {}).get("classification") == export.EVIDENCE_GAP, (case.name, r["ruleId"])


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_every_document_validates_against_the_vendored_schema(case: Case, tmp_path: Path) -> None:
    _, doc = case.run(tmp_path)
    try:
        jsonschema.validate(doc, SCHEMA)
    except jsonschema.ValidationError as exc:  # pragma: no cover - the message is the point
        pytest.fail(f"{case.name}: {exc.message} at {list(exc.absolute_path)}")


def test_every_sarif_producer_is_one_these_tests_run() -> None:
    """A module that writes a SARIF log names its version; a new one is a renderer these tests do not cover yet.
    `code/sarif.py` READS other tools' SARIF and writes none."""
    src = ROOT / "src" / "kube_noob"
    writers = sorted(
        str(p.relative_to(src))
        for p in src.rglob("*.py")
        if re.search(r'"version":\s*"2\.1\.0"', p.read_text(encoding="utf-8"))
    )
    assert writers == ["containment/export.py", "gate.py"], writers
