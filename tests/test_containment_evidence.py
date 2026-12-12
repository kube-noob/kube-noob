"""`posture contain --evidence DIR` (G506): a directory of exports, each file routed to the reader that reads it.

The rules this file holds:

- **A directory reads exactly as the flags would.** The same audit log, sensor file, CloudTrail file and audit policy
  give the same report, field for field, whether each is named with its own flag or found in `--evidence`.
- **A file's kind is told by the readers, never by its name.** `notes.txt` holding Falco JSON is sensor events;
  `audit.log` holding YAML is not an audit log.
- **A file no reader reads makes the report undetermined**, naming it: evidence that was not read may be what would
  have taken a verdict away. So does an empty file, a link that points at nothing, a link out of the directory.
- **What the command reads as something else is skipped, not unrecognised:** the manifests, the profile, a file given
  with its own flag. A second name for a file is read once.
- **A file one reader reads only part of still goes to that reader:** its alert counts, and its unread line makes the
  report undetermined.
- **Evidence not supplied changes nothing**, and is listed.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import evidence, profile
from tests.test_containment_audit_policy import CATCH_ALL
from tests.test_containment_cloudtrail import ISSUER, _irsa
from tests.test_containment_evidence_completeness import _later, _snapshot
from tests.test_containment_runtime import EXEC, OPENING, QUIET, T0, _event
from tests.test_containment_sensors import QUIET_RULE, _falco
from tests.test_containment_sideways import BASE, _dep

Doc = dict[str, Any]


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _lines(*docs: Doc) -> str:
    return "".join(json.dumps(d) + "\n" for d in docs)


POLICY = yaml.safe_dump({"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": [CATCH_ALL]})
# G531: evidence that can show it lost nothing, so that "a clean directory" is one. Two events, or one alert, read
# contained before it on what they could not have shown; `tests/test_containment_unproven_evidence.py` holds that
# they no longer do. The log has a rhythm (an event every 10 s from before the collection to two hours after it,
# no silence in it), and the Falco host wrote two metrics snapshots, one before the collection and one after it,
# that count no drop and between which its event count rose.
_FROM = datetime(2026, 12, 8, 9, 59, tzinfo=UTC)
RHYTHM = [
    _event("get", "configmaps", "x", at=(_FROM + timedelta(seconds=10 * i)).isoformat().replace("+00:00", "Z"))
    | {"auditID": f"rhythm-{i}"}
    for i in range(1, 727)
]
# The first snapshot is from before the collection (T0): two that do not span it prove nothing since (rt37 M3).
HEARTBEAT = [_snapshot("falco-x7k2q") | {"time": "2026-12-08T09:59:00.000000000Z"}, _later("falco-x7k2q")]
QUIET_LOG = _lines(OPENING, *RHYTHM, QUIET)
EXEC_LOG = _lines(OPENING, *RHYTHM, EXEC)
ALERT = _lines(_falco("Critical"))
#: When the input was collected: Falco's snapshots prove nothing since a time nobody gave (rt37 M3).
AT = ["--collected-at", T0]
ONE_NOTICE = _lines(_falco("Notice", rule=QUIET_RULE))
NOTICE = ONE_NOTICE + _lines(*HEARTBEAT)
#: The same file with one more alert in it: other bytes, and as proven. The snapshots are not written twice: a
#: repeated snapshot line is counted once (rt37 H1), so doubling them would change the bytes and prove nothing more.
NOTICE_CHANGED = ONE_NOTICE + NOTICE
TRAIL = json.dumps({"Records": [_irsa()]}, indent=2)


def _base(tmp_path: Path) -> list[str]:
    (tmp_path / "m.yaml").write_text(yaml.safe_dump_all([_dep(), *BASE]))
    (tmp_path / "p.yaml").write_text(
        yaml.safe_dump(
            {
                "apiVersion": profile.API_VERSION,
                "kind": profile.KIND,
                "spec": {"acceptedAssumptions": sorted(profile.KNOWN_ASSUMPTIONS)},
            }
        )
    )
    return [
        "--format",
        "json",
        "posture",
        "contain",
        "-f",
        str(tmp_path / "m.yaml"),
        "--profile",
        str(tmp_path / "p.yaml"),
    ]


def _contain(argv: list[str]) -> tuple[int, Doc]:
    rc, out, err = _run(argv)
    assert out, err
    return rc, json.loads(out)


def _dir(tmp_path: Path, files: dict[str, str | bytes]) -> Path:
    d = tmp_path / "evidence"
    d.mkdir(exist_ok=True)
    for name, body in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            (d / name).write_bytes(body)
        else:
            (d / name).write_text(body)
    return d


def test_the_negative_control_a_clean_directory_reads_as_the_flags_do(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"audit.log": QUIET_LOG, "falco.json": NOTICE, "policy.yaml": POLICY})
    rc_flags, by_flags = _contain(
        [
            *argv,
            "--audit-log",
            str(d / "audit.log"),
            "--sensor-events",
            str(d / "falco.json"),
            "--audit-policy",
            str(d / "policy.yaml"),
            "--collected-at",
            T0,
        ]
    )
    rc_dir, by_dir = _contain([*argv, "--evidence", str(d), "--collected-at", T0])
    ev = by_dir.pop("evidence")
    assert (rc_dir, by_dir) == (rc_flags, by_flags)
    assert rc_dir == 0, by_dir["workloads"]
    assert ev["reasons"] == [] and ev["unrecognised"] == []
    kinds = {f["path"]: f["kind"] for f in ev["files"]}
    assert kinds == {
        str(d / "audit.log"): "audit-log",
        str(d / "falco.json"): "sensor-events",
        str(d / "policy.yaml"): "audit-policy",
    }
    assert ev["notSupplied"] == [f"cloud-events: {evidence.NOT_SUPPLIED['cloud-events']}"]


def test_a_directory_of_gzipd_and_misnamed_files_reads_as_the_flags_do(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    plain = _dir(tmp_path, {"a.log": EXEC_LOG, "s.json": ALERT, "t.json": TRAIL, "pol.yaml": POLICY})
    rc_flags, by_flags = _contain(
        [
            *argv,
            "--audit-log",
            str(plain / "a.log"),
            "--sensor-events",
            str(plain / "s.json"),
            "--cloud-events",
            str(plain / "t.json"),
            "--audit-policy",
            str(plain / "pol.yaml"),
            "--cloud-cluster",
            ISSUER,
        ]
    )
    d = tmp_path / "collected"
    d.mkdir()
    (d / "kube-apiserver.log.1.gz").write_bytes(gzip.compress(EXEC_LOG.encode()))
    (d / "notes.txt").write_text(ALERT)
    (d / "sub").mkdir()
    (d / "sub" / "123456789012_CloudTrail_eu-west-1_x.json.gz").write_bytes(gzip.compress(TRAIL.encode()))
    (d / "sub" / "policy").write_text(POLICY)
    rc_dir, by_dir = _contain([*argv, "--evidence", str(d), "--cloud-cluster", ISSUER])
    ev = by_dir.pop("evidence")
    assert (rc_dir, by_dir) == (rc_flags, by_flags)
    assert by_dir["runtime"]["entered"] and by_dir["sensors"]["alerts"] and by_dir["cloud"]["exchanges"]
    assert sorted(f["kind"] for f in ev["files"]) == ["audit-log", "audit-policy", "cloud-events", "sensor-events"]
    for f in ev["files"]:
        assert f["sha256"] == hashlib.sha256(Path(f["path"]).read_bytes()).hexdigest()
        assert f["bytes"] == Path(f["path"]).stat().st_size
    assert ev["notSupplied"] == []


@pytest.mark.parametrize(
    ("name", "body", "why"),
    [
        ("README.md", "# what is in here\n", "no reader reads its first lines"),
        ("audit.log", "kind: Pod\nmetadata: {name: x}\n", "no reader reads its first lines"),
        ("empty.log", "", "it is empty"),
        ("mixed.json", ALERT + json.dumps(OPENING) + "\n", "more than one reader reads part of it"),
    ],
)
def test_a_file_no_reader_reads_makes_the_report_undetermined(tmp_path: Path, name: str, body: str, why: str) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": NOTICE, name: body})
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert (rc, report["verdict"]) == (5, "undetermined")
    assert all(w["verdict"] == "contained" for w in report["workloads"])
    ((only),) = [report["evidence"]["unrecognised"]]
    assert [u["path"] for u in only] == [str(d / name)]
    assert why in only[0]["reason"]
    assert any(str(d / name) in r for r in report["evidence"]["reasons"])


def test_a_link_that_points_at_nothing_or_out_of_the_directory_is_not_read(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "falco.json").write_text(ALERT)
    d = _dir(tmp_path, {"falco.json": NOTICE})
    os.symlink(tmp_path / "nowhere.log", d / "audit.log")
    os.symlink(outside, d / "more")
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert rc == 5
    assert sorted(u["path"] for u in report["evidence"]["unrecognised"]) == [str(d / "audit.log"), str(d / "more")]


def test_what_the_command_reads_as_something_else_is_skipped_and_a_second_name_read_once(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": NOTICE, "audit.log": QUIET_LOG})
    for name in ("m.yaml", "p.yaml"):
        os.link(tmp_path / name, d / name)
    os.symlink(d / "falco.json", d / "falco-again.json")
    # G531: with the policy that wrote the log and when the input was collected, or the log is unproven and exit 5.
    (tmp_path / "policy.yaml").write_text(POLICY)
    proven = ["--audit-policy", str(tmp_path / "policy.yaml"), "--collected-at", T0]
    rc, report = _contain([*argv, "--evidence", str(d), "--audit-log", str(d / "audit.log"), *proven])
    assert rc == 0, report
    ev = report["evidence"]
    assert ev["unrecognised"] == []
    reasons = {s["path"]: s["reason"] for s in ev["skipped"]}
    assert reasons == {
        str(d / "audit.log"): "given with --audit-log, not evidence",
        str(d / "falco.json"): f"another name for '{d / 'falco-again.json'}', read once",
        str(d / "m.yaml"): "a manifest given with -f, not evidence",
        str(d / "p.yaml"): "the profile, not evidence",
    }
    assert [f["path"] for f in ev["files"]] == [str(d / "falco-again.json")]
    # Read once: the alert and the two metrics snapshots of the one file, not six lines.
    assert report["sensors"]["lines"] == 3


def test_a_manifest_directory_beside_the_evidence_is_skipped(tmp_path: Path) -> None:
    _base(tmp_path)
    k8s = tmp_path / "bundle" / "k8s"
    k8s.mkdir(parents=True)
    (tmp_path / "m.yaml").rename(k8s / "m.yaml")
    (tmp_path / "bundle" / "falco.json").write_text(NOTICE)
    argv = ["--format", "json", "posture", "contain", "-f", str(k8s), "--profile", str(tmp_path / "p.yaml")]
    # With when the input was collected: Falco's snapshots prove nothing since a time nobody gave (rt37 M3).
    rc, report = _contain([*argv, "--evidence", str(tmp_path / "bundle"), "--collected-at", T0])
    assert rc == 0, report["evidence"]
    assert report["evidence"]["skipped"] == [
        {"path": str(k8s / "m.yaml"), "reason": "a manifest given with -f, not evidence"}
    ]


def test_an_alert_beside_a_line_no_reader_reads_still_counts(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": "not json at all\n" + ALERT})
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert [f["kind"] for f in report["evidence"]["files"]] == ["sensor-events"]
    assert report["sensors"]["unread"] == 1
    assert [a["rule"] for a in report["sensors"]["alerts"]] == ["Terminal shell in container"]
    assert rc == 5


def test_audit_policies_must_be_one_and_must_describe_a_log(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"p1.yaml": POLICY, "audit.log": QUIET_LOG})
    (tmp_path / "p2.yaml").write_text(POLICY)
    rc, _, err = _run([*argv, "--evidence", str(d), "--audit-policy", str(tmp_path / "p2.yaml")])
    assert rc == 2 and "more than one audit policy" in err
    (d / "audit.log").unlink()
    rc, _, err = _run([*argv, "--evidence", str(d)])
    assert rc == 2 and "no audit log for it to describe" in err


def test_collected_at_and_cloud_cluster_are_satisfied_by_evidence(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"t.json": TRAIL, "audit.log": QUIET_LOG})
    rc, report = _contain([*argv, "--evidence", str(d), "--collected-at", T0, "--cloud-cluster", ISSUER])
    assert report["cloud"]["records"] == 1 and report["runtime"] is not None
    rc, _, err = _run([*argv, "--evidence", str(tmp_path / "nowhere")])
    assert rc == 2 and "--evidence names a file or a directory" in err


def test_the_text_and_the_page_say_what_was_read_and_what_was_not(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": NOTICE, "README.md": "hello\n"})
    args = [a for a in argv if a not in ("--format", "json")]
    rc, out, _ = _run(["--format", "text", *args, "--evidence", str(d)])
    assert rc == 5
    assert f"  read: '{d / 'falco.json'}' as sensor-events" in out
    assert f"evidence: '{d / 'README.md'}' could not be read as evidence" in out
    assert "not supplied: audit-log" in out
    rc, page, _ = _run(["--format", "html", *args, "--evidence", str(d)])
    assert "The evidence given" in page and "Not read, so the report is undetermined" in page
    assert "README.md" in page and "Unrecognised" not in page.split("<main>")[0]


def test_every_kind_the_corpus_reads_whole_is_told_as_that_kind(tmp_path: Path) -> None:
    samples = {
        "audit-log": EXEC_LOG,
        "sensor-events": ALERT,
        "cloud-events": TRAIL,
        "audit-policy": POLICY,
    }
    for kind, body in samples.items():
        f = tmp_path / f"{kind}.bin"
        f.write_text(body)
        assert evidence.kind_of(f) == (kind, "")
        f.write_bytes(gzip.compress(body.encode()))
        assert evidence.kind_of(f) == (kind, "")


def test_a_page_whose_evidence_section_is_unreadable_says_so_and_claims_nothing(tmp_path: Path) -> None:
    from kube_noob.containment import html

    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": NOTICE})
    _, report = _contain([*argv, "--evidence", str(d), *AT])
    assert report["verdict"] == "contained"
    report["evidence"]["files"] = "not a list"
    page = html.render_html(report)
    assert "The evidence section of this report is unreadable" in page
    assert "<h1>Unrecognised</h1>" in page


# rt17 (Fable) on G506: each finding, reproduced.


def test_every_member_of_a_gzipd_file_is_read_and_bytes_after_one_are_not_ignored(tmp_path: Path) -> None:
    """rt17 H1: a rotated log is members appended to one file; the exec in the second member read as contained."""
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"audit.log.gz": gzip.compress(QUIET_LOG.encode()) + gzip.compress(EXEC_LOG.encode())})
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert report["runtime"]["entered"], report["runtime"]
    assert rc == 5
    (d / "audit.log.gz").write_bytes(gzip.compress(QUIET_LOG.encode()) + b"trailing bytes")
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert rc == 5 and "not a whole gzip stream" in report["evidence"]["unrecognised"][0]["reason"]
    (d / "audit.log.gz").write_bytes(gzip.compress(QUIET_LOG.encode())[:-6])
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert rc == 5 and "cut short" in report["evidence"]["unrecognised"][0]["reason"]


def test_the_cloud_events_flag_reads_every_member_too(tmp_path: Path) -> None:
    from kube_noob.containment import cloud

    other = json.dumps({"Records": [{"eventSource": "s3.amazonaws.com", "eventName": "GetObject"}]})
    second = json.dumps({"Records": [_irsa()]})
    log = cloud.read_bytes(gzip.compress((other + "\n").encode()) + gzip.compress(second.encode()))
    assert len(log.exchanges) == 1 and log.records == 2 and not log.unread


def test_a_log_inside_a_manifest_directory_is_still_evidence(tmp_path: Path) -> None:
    """rt17 H2: `-f c --evidence c/evidence` skipped the log as part of the manifests, which never read it."""
    _base(tmp_path)
    c = tmp_path / "c"
    (c / "evidence").mkdir(parents=True)
    (tmp_path / "m.yaml").rename(c / "m.yaml")
    (c / "evidence" / "audit.log").write_text(EXEC_LOG)
    (c / "evidence" / "policy.yaml").write_text(POLICY)
    argv = ["--format", "json", "posture", "contain", "-f", str(c), "--profile", str(tmp_path / "p.yaml")]
    rc, report = _contain([*argv, "--evidence", str(c / "evidence")])
    assert sorted(f["kind"] for f in report["evidence"]["files"]) == ["audit-log", "audit-policy"]
    assert report["runtime"]["entered"] and rc == 5


def test_a_gzip_bomb_is_never_expanded_into_memory(tmp_path: Path) -> None:
    """rt17 M1: a 512 KiB file took about 5.6 GB to tell its kind."""
    import tracemalloc

    bomb = tmp_path / "bomb.gz"
    bomb.write_bytes(gzip.compress(b"\n" * (64 * 1024 * 1024)))
    falco = tmp_path / "falco.gz"
    falco.write_bytes(gzip.compress((ONE_NOTICE * 200_000).encode()))
    tracemalloc.start()
    try:
        assert evidence.kind_of(bomb)[0] is None
        found = evidence.gather([str(falco)], flagged={}, inputs={})
        assert sum(1 for _ in evidence.lines(found.files[0], "utf-8-sig")) == 200_000
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024, peak


def test_a_filesystem_with_no_inodes_does_not_make_every_file_the_same(tmp_path: Path) -> None:
    """rt17 M2: FUSE and SMB mounts can report inode 0 for every file; each then read as a second name."""
    from types import SimpleNamespace

    assert evidence._ident(SimpleNamespace(st_dev=7, st_ino=0)) is None
    assert evidence._ident(SimpleNamespace(st_dev=7, st_ino=3)) == (7, 3)


def test_fix_may_not_overwrite_evidence(tmp_path: Path) -> None:
    """rt17 M3: `--evidence ev --fix ev/audit.log` skipped the log as the fix output, then overwrote it."""
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"audit.log": EXEC_LOG})
    rc, _, err = _run([*argv, "--evidence", str(d), "--fix", str(d / "audit.log")])
    assert rc == 2 and "--fix would overwrite" in err
    assert (d / "audit.log").read_text() == EXEC_LOG


def test_a_pipe_in_the_directory_is_not_read_as_nothing(tmp_path: Path) -> None:
    """rt17 L1: a FIFO was neither read, nor unrecognised, nor skipped."""
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": NOTICE})
    os.mkfifo(d / "sensor.pipe")
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert rc == 5
    assert [u["path"] for u in report["evidence"]["unrecognised"]] == [str(d / "sensor.pipe")]
    assert "not a regular file" in report["evidence"]["unrecognised"][0]["reason"]


def test_a_one_line_event_list_longer_than_the_sniff_is_an_audit_log(tmp_path: Path) -> None:
    """rt17 L2: `kubectl get --raw` writes an EventList on one line; past 1 MiB it read as unrecognised."""
    quiet = [OPENING, *({**QUIET, "auditID": f"q{i}"} for i in range(4000))]
    body = json.dumps({"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": quiet})
    assert len(body) > evidence.SNIFF_BYTES and "\n" not in body
    f = tmp_path / "events.json"
    f.write_text(body)
    assert evidence.kind_of(f) == ("audit-log", "")


def test_a_file_that_changes_while_it_is_read_makes_the_report_undetermined(tmp_path: Path) -> None:
    """rt17 L3: the digest was of the file before an exec was appended, and the reader counted the exec."""
    d = _dir(tmp_path, {"audit.log": QUIET_LOG})
    found = evidence.gather([str(d)], flagged={}, inputs={})
    found.recheck()
    assert found.unrecognised == []
    with (d / "audit.log").open("a") as fh:
        fh.write(json.dumps(EXEC) + "\n")
    found.recheck()
    assert found.unrecognised == [(str(d / "audit.log"), found.unrecognised[0][1])]
    assert "changed while it was read" in found.unrecognised[0][1]
    assert found.section(set())["reasons"]


def test_the_page_headline_says_the_cause_is_not_a_workload(tmp_path: Path) -> None:
    """rt17 L4: with every workload contained, the page's headline blamed a path out nobody followed."""
    argv = [a for a in _base(tmp_path) if a not in ("--format", "json")]
    d = _dir(tmp_path, {"falco.json": NOTICE, "README.md": "hello\n"})
    rc, page, _ = _run(["--format", "html", *argv, "--evidence", str(d)])
    assert rc == 5
    head = page.split("</header>")[0]
    assert "No workload is undetermined by itself" in head


def test_the_caller_can_name_files_that_are_not_evidence(tmp_path: Path) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"falco.json": NOTICE, "README.md": "hello\n", "sums/SHA256SUMS": "abc  falco.json\n"})
    rc, report = _contain(
        [*argv, "--evidence", str(d), "--evidence-ignore", "README.md", "--evidence-ignore", "sums/*", *AT]
    )
    assert rc == 0, report["evidence"]
    assert {s["path"]: s["reason"] for s in report["evidence"]["skipped"]} == {
        str(d / "README.md"): "ignored by --evidence-ignore 'README.md'",
        str(d / "sums" / "SHA256SUMS"): "ignored by --evidence-ignore 'sums/*'",
    }
    rc, report = _contain([*argv, "--evidence", str(d), "--evidence-ignore", "*.md"])
    assert rc == 5 and [u["path"] for u in report["evidence"]["unrecognised"]] == [str(d / "sums" / "SHA256SUMS")]
    assert "--evidence-ignore" in report["evidence"]["reasons"][0]
    rc, _, err = _run([*argv, "--evidence-ignore", "*.md"])
    assert rc == 2 and "give --evidence too" in err


def test_the_command_rechecks_each_file_after_reading_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    argv = _base(tmp_path)
    d = _dir(tmp_path, {"audit.log": QUIET_LOG})
    real = evidence.lines

    def appending(f: evidence.File, encoding: str) -> Any:
        yield from real(f, encoding)
        with f.path.open("a") as fh:
            fh.write(json.dumps(QUIET | {"auditID": "late"}) + "\n")

    monkeypatch.setattr(evidence, "lines", appending)
    rc, report = _contain([*argv, "--evidence", str(d)])
    assert rc == 5
    assert "changed while it was read" in report["evidence"]["unrecognised"][0]["reason"]
