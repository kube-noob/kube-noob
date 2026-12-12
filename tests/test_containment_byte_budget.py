"""`posture contain` reads under a byte budget of its own (G528).

G524 gave it its own object and time budgets and left the bytes at the command line's shared cap, 16,000,000, which
no flag raised. 20,000 objects of the realistic mix are 23 MB (bench/contain.json), so `--max-objects 20000` was
refused by the byte cap before one object was counted. The budget is contain's now: `budget.DEFAULT_MAX_BYTES`,
`--max-bytes` up to `budget.MAX_BYTES_CEILING`, a refusal that exits 4 and names the budget.

The negative control comes first: every other command keeps the shared cap, and says what it always said.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from kube_noob import limits, yamlio
from kube_noob.containment import budget
from tests.test_containment_limits import RENDERERS, ROOT, _bundle, _run, _write

# --- the negative controls ---


def test_the_shared_cap_did_not_move_and_other_commands_still_read_under_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert limits.MAX_LOCAL_BYTES == 16_000_000 and yamlio.MAX_INPUT_BYTES == 16_000_000
    assert limits.local_bytes() == limits.MAX_LOCAL_BYTES  # no run's budget is held here
    monkeypatch.setattr(limits, "MAX_LOCAL_BYTES", 2_000)
    path = _write(tmp_path, _bundle(30))
    for argv in (["audit", "-f", str(path)], ["posture", "scan", "-f", str(path)], ["gate", "-f", str(path)]):
        code, _, err = _run(argv)
        assert code == 4 and "budget" not in err and "one run reads at most 2,000" in err, (argv, err)


def test_a_directory_given_to_another_command_is_still_counted_against_the_shared_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "MAX_LOCAL_BYTES", 2_000)
    _write(tmp_path, _bundle(30))
    code, _, err = _run(["posture", "scan", "-f", str(tmp_path)])
    assert code == 4 and "one run reads at most 2,000" in err and "budget" not in err


def test_an_input_under_the_budget_is_read_as_before(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(30))
    code, out, _ = _run(["posture", "contain", "-f", str(path), "--format", "json"])
    assert code in {0, 1, 5} and json.loads(out)["verdict"]


# --- the budget is contain's own ---


def test_contain_is_not_refused_by_the_cap_every_other_command_shares(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What G528 is for: an input over the shared cap and under contain's own budget is read."""
    monkeypatch.setattr(limits, "MAX_LOCAL_BYTES", 2_000)
    path = _write(tmp_path, _bundle(30))
    assert path.stat().st_size > 2_000
    code, out, err = _run(["posture", "contain", "-f", str(path), "--format", "json"])
    assert code in {0, 1, 5} and json.loads(out)["verdict"], err
    # A directory of manifests is counted against the same budget, not the shared cap.
    code, out, err = _run(["posture", "contain", "-f", str(tmp_path), "--format", "json"])
    assert code in {0, 1, 5} and json.loads(out)["verdict"], err


@pytest.mark.parametrize("extra", RENDERERS)
def test_over_max_bytes_is_refused_with_exit_4_naming_the_budget_and_nothing_is_written(
    tmp_path: Path, extra: list[str]
) -> None:
    path = _write(tmp_path, _bundle(30))
    size = len(path.read_text(encoding="utf-8").encode())
    code, out, err = _run(["posture", "contain", "-f", str(path), "--max-bytes", "2000", *extra])
    assert code == 4 and out == ""
    assert f"posture contain refused the input: byte budget exceeded, limit 2,000 bytes, observed {size:,}" in err
    assert f"give --max-bytes (at most {budget.MAX_BYTES_CEILING:,})" in err and "no verdict is given" in err


def test_the_refusal_writes_no_fix_file_and_no_receipt(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(30))
    fix, receipt = tmp_path / "fixed.yaml", tmp_path / "receipt.json"
    argv = ["posture", "contain", "-f", str(path), "--max-bytes", "2000", "--fix", str(fix), "--receipt", str(receipt)]
    assert _run(argv)[0] == 4 and not fix.exists() and not receipt.exists()


def test_a_directory_over_max_bytes_is_refused_before_its_files_are_parsed(tmp_path: Path) -> None:
    for i in range(3):
        _write(tmp_path, _bundle(30), name=f"m{i}.yaml")
    code, out, err = _run(["posture", "contain", "-f", str(tmp_path), "--max-bytes", "3000"])
    assert code == 4 and out == "" and "byte budget exceeded, limit 3,000 bytes" in err
    assert f"the manifests under {tmp_path}" in err


def test_the_exact_size_is_read_and_one_byte_less_is_refused(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(30))
    size = path.stat().st_size
    assert _run(["posture", "contain", "-f", str(path), "--max-bytes", str(size), "--format", "json"])[0] in {0, 1, 5}
    assert _run(["posture", "contain", "-f", str(path), "--max-bytes", str(size - 1)])[0] == 4


@pytest.mark.parametrize("value", ["0", "-1", str(budget.MAX_BYTES_CEILING + 1)])
def test_a_max_bytes_outside_its_range_is_a_usage_error_before_anything_is_read(tmp_path: Path, value: str) -> None:
    code, out, err = _run(["posture", "contain", "-f", str(tmp_path / "absent.yaml"), "--max-bytes", value])
    assert code == 2 and out == "" and "--max-bytes is" in err and f"at most {budget.MAX_BYTES_CEILING:,}" in err


def test_the_budget_ends_with_the_run(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(30))
    assert _run(["posture", "contain", "-f", str(path), "--max-bytes", "100000000", "--format", "json"])[0] != 4
    assert limits.current_budget() is None and limits.local_bytes() == limits.MAX_LOCAL_BYTES


# --- sized from the measurement ---


def _rows() -> list[dict[str, object]]:
    return list(json.loads((ROOT / "bench" / "contain.json").read_text(encoding="utf-8")))


def test_the_default_admits_what_the_default_object_budget_admits() -> None:
    """A byte budget below what the object budget lets through only refuses first, which is what the shared cap did.
    Held to the record: every measured input of at most the default object count fits the default bytes, and the
    realistic mix at 20,000 objects -- the input G528 is about -- fits without a flag."""
    assert budget.DEFAULT_MAX_BYTES == budget.DEFAULT_MAX_OBJECTS * budget.BYTES_PER_OBJECT == 32_000_000
    rows = _rows()
    small = [r for r in rows if int(str(r["objects"])) <= budget.DEFAULT_MAX_OBJECTS]
    assert small and all(int(str(r["bytes"])) <= budget.DEFAULT_MAX_BYTES for r in small)
    (big,) = [r for r in rows if r["shape"] == "realistic" and r["objects"] == 20_000 and not r["flags"]]
    assert limits.MAX_LOCAL_BYTES < int(str(big["bytes"])) <= budget.DEFAULT_MAX_BYTES
    assert big["exitCodes"] != [4] and big["refusedBy"] == [] and big["byteCapLifted"] is False
    measured = max(int(str(r["bytes"])) / int(str(r["objects"])) for r in rows if r["shape"] == "realistic")
    assert measured < budget.BYTES_PER_OBJECT


def test_no_recorded_run_is_refused_for_its_bytes_any_more() -> None:
    assert not [r for r in _rows() if "byte" in list(r["refusedBy"])]  # type: ignore[call-overload]


def test_the_ceiling_admits_the_object_ceiling_of_the_measured_mix() -> None:
    per_object = 23_056_545 / 20_000  # the realistic mix, bench/contain.json
    assert budget.MAX_OBJECTS_CEILING * per_object < budget.MAX_BYTES_CEILING == 256_000_000


def test_the_benchmark_measures_under_the_ceiling_the_command_has() -> None:
    spec = importlib.util.spec_from_file_location("bench_contain", ROOT / "scripts" / "bench_contain.py")
    assert spec is not None and spec.loader is not None
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    assert bench.MAX_BYTES == budget.MAX_BYTES_CEILING


def test_the_help_and_the_refusal_name_the_flag() -> None:
    from kube_noob import cli

    parser = cli.build_parser()
    a = parser.parse_args(["posture", "contain", "-f", "x"])
    assert a.max_bytes is None
    assert "--max-bytes" in budget.ADVICE["byte"] and "max-bytes" not in budget.MCP_ADVICE["byte"]


# --- rt36 ---


def test_a_file_over_the_budget_is_refused_by_its_size_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt36 L1: the file was read whole and then refused (256 MB cost 563 MB of memory to say no)."""
    path = _write(tmp_path, _bundle(30))
    size = path.stat().st_size
    opened: list[str] = []
    real = Path.read_text

    def spy(self: Path, *args: object, **kwargs: object) -> str:
        opened.append(self.name)
        return real(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", spy)
    code, out, err = _run(["posture", "contain", "-f", str(path), "--max-bytes", str(size - 1)])
    assert code == 4 and out == "" and "in the manifests given with -f" in err
    assert path.name not in opened
    # Two files that fit one by one and not together are refused the same way.
    other = _write(tmp_path, _bundle(30), name="more.yaml")
    code, _, err = _run(["posture", "contain", "-f", str(path), "-f", str(other), "--max-bytes", str(size + 10)])
    assert code == 4 and f"observed {size + other.stat().st_size:,} bytes" in err and "more.yaml" not in opened
    # The negative control: under the budget the file is read.
    assert _run(["posture", "contain", "-f", str(path), "--max-bytes", str(size), "--format", "json"])[0] != 4
    assert path.name in opened


def test_the_help_says_the_byte_budget_is_the_flags_and_counts_manifests_only(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt36 L2, L3: the description still said "more than 16,000,000 bytes", and nothing said that evidence is not
    counted or what bounds it instead (cloud.MAX_EXPANDED, evidence.MAX_POLICY, evidence.MAX_FILES)."""
    from kube_noob import cli
    from kube_noob.containment import cloud, evidence

    monkeypatch.setenv("COLUMNS", "4000")  # one line per option: argparse breaks a narrow line at a hyphen
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["posture", "contain", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "more bytes of manifest text than --max-bytes" in text and "more than 16,000,000 bytes" not in text
    assert "It counts manifests only" in text and "under --time-budget" in text
    assert cloud.MAX_EXPANDED == 512 * 1024 * 1024 and "512 MiB expanded" in text
    assert evidence.MAX_POLICY == 1024 * 1024 and "past 1 MiB" in text
    assert evidence.MAX_FILES == 1000 and "--evidence past 1,000 files" in text
