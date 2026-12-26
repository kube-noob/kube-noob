"""docs/kyverno.md is what the commands answer to the small policies of scripts/kyverno_doc.yaml."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import kyverno_doc as page  # noqa: E402

from kube_noob import kyverno_shape  # noqa: E402


def test_the_committed_page_is_what_the_code_says() -> None:
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "kyverno_doc.py"), "--check"], capture_output=True,
                          text=True, check=False, timeout=120)  # fmt: skip
    assert done.returncode == 0, done.stderr


def test_a_page_that_says_something_else_is_stale(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    old = tmp_path / "kyverno.md"
    monkeypatch.setattr(page, "DOC", old)
    monkeypatch.setattr(sys, "argv", ["kyverno_doc.py", "--check"])
    assert page.main() == 1
    old.write_text(page.page().replace("| yes |", "| no |", 1), encoding="utf-8")
    assert page.main() == 1
    old.write_text(page.page(), encoding="utf-8")
    assert page.main() == 0


def test_every_policy_of_the_page_is_one_kyverno_takes() -> None:
    # A row about a policy Kyverno would refuse says nothing about leaving Kyverno.
    for section, kind in (("validate", "Pod"), ("mutate", "Pod"), ("generate", "Namespace")):
        for what, body in page.cases(section, "rule"):
            assert not kyverno_shape.wrong(page.policy(body, kind), strict=True), what
    for what, body in page.cases("cleanup", "spec"):
        assert not kyverno_shape.wrong(page.cleanup(body), strict=True), what
    for what, body in page.cases("images", "entry"):
        assert not kyverno_shape.wrong(page.images(body), strict=True), what


def test_each_reason_on_the_page_is_said_and_none_is_empty() -> None:
    for line in page.page().splitlines():
        if "| no" in line:
            assert "| no: " in line and "no: |" not in line, line
