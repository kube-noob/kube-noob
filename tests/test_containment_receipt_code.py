"""A containment receipt binds the code that decided, not only its version string (G553).

`tool.version` says which release wrote the receipt. A development build, a patched install or a fork can carry
the same version with different readers or decision tables, and so decide the same evidence differently. The
receipt binds a digest of every file of the kube-noob package that ran, by its path inside the package, and a
verify run by other code says so beside the verdict.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kube_noob.containment import receipt as contain_receipt
from tests.test_containment_receipt import Case


def test_the_receipt_binds_the_code_that_decided(tmp_path: Path) -> None:
    scope = Case(tmp_path).write()["doc"]["payload"]["scope"]
    code = scope["code"]
    assert code["sha256"] == contain_receipt.code_digest()["sha256"] and len(code["sha256"]) == 64
    assert code["files"] > 100 and "path inside the package" in code["covers"]


def test_the_same_code_verifies_with_no_note_about_it(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    code, report = case.verify()
    check = report["receiptCheck"]
    assert code == 0 and check["status"] == "matches"
    assert check["receipt"]["codeDigest"] == check["receipt"]["codeDigestNow"]
    assert not any("other code" in n for n in check["notes"])


def test_other_code_under_the_same_version_is_said(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = Case(tmp_path)
    case.write()
    other = dict(contain_receipt.code_digest()) | {"sha256": "0" * 64}
    monkeypatch.setattr(contain_receipt, "code_digest", lambda: other)
    code, report = case.verify()
    check = report["receiptCheck"]
    assert check["status"] == "matches" and code == 0
    (note,) = [n for n in check["notes"] if "other code" in n]
    assert check["receipt"]["codeDigest"][:12] in note and "0" * 12 in note


def test_the_digest_moves_with_one_byte_of_one_file(tmp_path: Path) -> None:
    pkg = tmp_path / "kube_noob"
    (pkg / "containment").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "containment" / "enums.py").write_text("SHELLS = ('sh',)\n")
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "x.pyc").write_bytes(b"\0")
    before = contain_receipt.digest_tree(pkg)
    (pkg / "containment" / "enums.py").write_text("SHELLS = ('sh', 'bash')\n")
    after = contain_receipt.digest_tree(pkg)
    assert before["files"] == after["files"] == 2 and before["sha256"] != after["sha256"]
    (pkg / "__pycache__" / "x.pyc").write_bytes(b"\1")
    assert contain_receipt.digest_tree(pkg) == after


def test_a_receipt_from_before_this_is_said_to_bind_no_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = Case(tmp_path)
    monkeypatch.setattr(contain_receipt, "code_digest", lambda: None)
    case.write()
    monkeypatch.undo()
    _code, report = case.verify()
    assert any("binds no code digest" in n for n in report["receiptCheck"]["notes"])
