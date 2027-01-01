"""`policy images` (G698): what is written. scripts/image_gate_test.py asks a real API server what it does with it."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import image_gate as gate
from kube_noob.cli import main

Obj = dict[str, Any]
NOW = datetime(2026, 12, 31, 12, tzinfo=UTC)
MADE = "2026-12-30T00:00:00Z"
A, B = "a" * 64, "b" * 64


def scan(at: Path, digest: str, severity: str = "", fixed: str = "2", whole: bool = True) -> str:
    hole = {"VulnerabilityID": "CVE-2026-1001", "PkgName": "p", "InstalledVersion": "1", "Severity": severity}
    result: Obj = {"Target": "x", "Class": "lang-pkgs", "Type": "node-pkg", "Packages": [{"Name": "p", "Version": "1"}]}
    if severity:
        result["Vulnerabilities"] = [{**hole, "FixedVersion": fixed}]
    names = [f"r.example.com/shop@sha256:{digest}"] if digest else []
    doc = {"SchemaVersion": 2, "ArtifactName": "r.example.com/shop", "ArtifactType": "container_image"}
    more = {
        "Metadata": {"RepoDigests": names},
        "Results": [result] if whole else [],
        "CreatedAt": MADE,
    }
    at.write_text(json.dumps({**doc, **more}))
    return str(at)


def status(image: str) -> Obj:
    ran = image if "@" in image else f"docker.io/library/nginx@sha256:{'c' * 64}"
    return {"name": "c", "image": image, "imageID": ran, "state": {"running": {}}}


def pods(at: Path, *images: str, namespace: str = "shop") -> str:
    items = [
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": f"p{i}", "namespace": namespace},
            "spec": {"containers": [{"name": "c", "image": x}]},
            "status": {"phase": "Running", "containerStatuses": [status(x)]},
        }
        for i, x in enumerate(images)
    ]
    at.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}))
    return str(at)


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, Obj]:
    code = main(["policy", "images", *argv, "--format", "json"])
    got = capsys.readouterr()
    return code, json.loads(got.out) if got.out.strip() else {"error": got.err}


def held(path: Path) -> dict[str, str]:
    docs = list(yaml.safe_load_all(path.read_text()))
    assert [d["kind"] for d in docs][1:] == [
        "ConfigMap", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"
    ]  # fmt: skip
    return dict(docs[1]["data"])


def test_an_image_is_refused_by_its_digest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad, good = scan(tmp_path / "a.json", A, "CRITICAL"), scan(tmp_path / "b.json", B)
    out = tmp_path / "gate.yaml"
    code, r = run(capsys, "-r", bad, "-r", good, "-o", str(out))
    assert code == 0 and r["count"] == {"deny": 1, "exempt": 0, "unknown": 0, "ok": 1}
    assert held(out) == {f"sha256-{A}": "no;CVE-2026-1001 (critical-fixable)"}


@pytest.mark.parametrize(
    ("severity", "fixed", "rule", "refused"),
    [
        ("CRITICAL", "", "critical-fixable", 0),
        ("CRITICAL", "", "critical", 1),
        ("HIGH", "2", "critical", 0),
        ("HIGH", "2", "high-fixable", 1),
        ("CRITICAL", "2", "high", 1),
    ],
)
def test_what_a_rule_refuses(
    severity: str, fixed: str, rule: str, refused: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, r = run(capsys, "-r", scan(tmp_path / "a.json", A, severity, fixed), "--refuse", rule)
    assert r["count"]["deny"] == refused


def test_an_empty_scan_is_no_clean_image(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = scan(tmp_path / "a.json", A, whole=False)
    code, r = run(capsys, "-r", empty)
    assert code == 5 and r["count"]["ok"] == 0 and "not decided" in r["notDetermined"][0]
    out = tmp_path / "gate.yaml"
    run(capsys, "-r", empty, "--only-scanned", "-o", str(out))
    assert held(out)[f"sha256-{A}"].startswith("no;")


def test_a_report_without_a_digest_says_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, r = run(capsys, "-r", scan(tmp_path / "a.json", "", "CRITICAL"))
    assert code == 5 and "no digest" in r["notDetermined"][0]


def test_two_reports_about_one_image_and_the_worse_one_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad, good = scan(tmp_path / "a.json", A, "CRITICAL"), scan(tmp_path / "b.json", A)
    for order in ((bad, good), (good, bad)):
        assert run(capsys, "-r", order[0], "-r", order[1])[1]["count"]["deny"] == 1


def test_a_scan_counts_until_a_day(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "gate.yaml"
    run(capsys, "-r", scan(tmp_path / "a.json", A), "--max-scan-age", "7", "--only-scanned", "-o", str(out))
    assert held(out) == {f"sha256-{A}": "until 2027-01-06T00:00:00Z;scan"}


def test_refusing_needs_to_know_what_runs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = scan(tmp_path / "a.json", A, "CRITICAL")
    code, r = run(capsys, "-r", bad, "--deny")
    assert code == 2 and "--running" in r["error"]
    live = pods(tmp_path / "p.json", f"r.example.com/shop@sha256:{A}")
    code, r = run(capsys, "-r", bad, "--deny", "--running", live)
    assert code == 1 and [s["container"] for s in r["couldNotStartAgain"]] == ["shop/p0[c]"]
    out = tmp_path / "gate.yaml"
    code, r = run(capsys, "-r", bad, "--deny", "--running", live, "--grace", "7", "-o", str(out))
    assert code == 0 and held(out)[f"sha256-{A}"].startswith("until ")
    docs = list(yaml.safe_load_all(out.read_text()))
    assert docs[3]["spec"]["validationActions"] == ["Deny"]


def test_a_tag_that_runs_gets_no_grace(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """There is no digest that the grace could be written for, so it would stop, and that is no exit 0."""
    good, live = scan(tmp_path / "a.json", A), pods(tmp_path / "p.json", "nginx:1")
    code, r = run(capsys, "-r", good, "--deny", "--running", live, "--grace", "7")
    assert code == 1 and "a tag" in r["couldNotStartAgain"][0]["why"]
    assert run(capsys, "-r", good, "--deny", "--running", live, "--allow-tags")[0] == 0


def test_namespaces_that_are_left_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = scan(tmp_path / "a.json", A, "CRITICAL")
    for space, more in (("kube-system", []), ("ci", ["--exclude-namespace", "ci"]), ("openshift-dns", ["--openshift"])):
        live = pods(tmp_path / "p.json", f"r.example.com/shop@sha256:{A}", namespace=space)
        assert run(capsys, "-r", bad, "--running", live, *more)[1]["couldNotStartAgain"] == []


def exempt(**more: Any) -> Obj:
    return {"image": f"x@sha256:{A}", "owner": "ann", "ticket": "S-1", "until": "2027-01-31", "reason": "a; b", **more}


def test_an_exemption_says_who_why_and_until_when() -> None:
    (e,), over = gate.exemptions([{"exemptions": [exempt()]}], NOW, 90)
    assert (e.digest, e.until, over) == (A, datetime(2027, 2, 1, tzinfo=UTC), [])
    entry = gate._entry(gate.Verdict(A, "x", "exempt", e.reason, e.until, e.owner, e.ticket))
    assert entry == "until 2027-02-01T00:00:00Z;ann S-1;a  b"
    assert gate.exemptions([[exempt(until="2026-12-01")]], NOW, 90)[1]


@pytest.mark.parametrize(
    "wrong",
    [
        {"owner": ""}, {"ticket": None}, {"until": ""}, {"until": "soon"}, {"until": "2028-01-01"}, {"image": "x:1"},
        {"vulnerability": "CVE-2026-1001"}, {"image": ""}, {"untill": "2027-01-01"},
    ],
)  # fmt: skip
def test_an_exemption_that_says_less_is_refused(wrong: Obj) -> None:
    with pytest.raises(gate.GateError):
        gate.exemptions([{"exemptions": [exempt(**wrong)]}], NOW, 90)


@pytest.mark.parametrize("junk", [None, 5, "x", {"a": 1}, {"exemptions": {"a": 1}}, [5], [None]])
def test_exemptions_of_another_shape(junk: Any) -> None:
    with pytest.raises(gate.GateError):
        gate.exemptions([junk], NOW, 90)


def test_a_hole_let_through_does_not_let_the_next_one_through(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    until = (datetime.now(UTC) + timedelta(days=5)).strftime("%Y-%m-%d")
    bad, e = scan(tmp_path / "a.json", A, "CRITICAL"), tmp_path / "e.yaml"
    for cve, state in (("CVE-2026-1001", "exempt"), ("CVE-2026-1002", "deny")):
        e.write_text(yaml.safe_dump({"exemptions": [exempt(image="", vulnerability=cve, until=until)]}))
        _, r = run(capsys, "-r", bad, "--exemptions", str(e))
        assert r["images"][0]["verdict"] == state


def test_a_list_that_a_configmap_does_not_hold_is_refused() -> None:
    with pytest.raises(gate.GateError, match="ConfigMap"):
        gate.params(gate.Verdict(f"{i:064x}", "x", "deny", "y" * 100) for i in range(9000))


def test_a_hole_that_nobody_rated_is_not_decided(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dull = scan(tmp_path / "a.json", A, "UNKNOWN")
    code, r = run(capsys, "-r", dull)
    assert code == 5 and r["images"][0]["verdict"] == "unknown" and "no severity" in r["images"][0]["why"]
    assert run(capsys, "-r", scan(tmp_path / "b.json", A, "UNKNOWN", fixed=""))[0] == 0, "the rule asks for a fix"
    assert run(capsys, "-r", dull, "--refuse", "exploited")[0] == 0


def test_a_list_without_a_pod_is_no_list_of_what_runs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = scan(tmp_path / "a.json", A)
    for text in ("{}", '{"apiVersion": "v1", "kind": "List", "items": []}'):
        (tmp_path / "p.json").write_text(text)
        assert run(capsys, "-r", good, "--deny", "--running", str(tmp_path / "p.json"))[0] == 2


def test_what_has_no_pod_now_is_looked_at_too(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    template = {"spec": {"containers": [{"name": "c", "image": "busybox:1"}]}}
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "j", "namespace": "shop"},
           "spec": {"schedule": "@daily", "jobTemplate": {"spec": {"template": template}}}}  # fmt: skip
    bad = {"spec": {"containers": [{"name": "c", "image": f"r.example.com/shop@sha256:{A}"}]}}
    deploy = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d", "namespace": "shop"},
              "spec": {"replicas": 0, "template": bad}}  # fmt: skip
    made = {**deploy, "kind": "ReplicaSet"}
    made["metadata"] = {"name": "d-1", "namespace": "shop", "ownerReferences": [{"kind": "Deployment", "name": "d"}]}
    (tmp_path / "w.yaml").write_text(yaml.safe_dump_all([job, deploy, made]))
    report = scan(tmp_path / "a.json", A, "CRITICAL")
    live = pods(tmp_path / "p.json", f"r.example.com/other@sha256:{B}")
    code, r = run(capsys, "-r", report, "--running", live, "--running", str(tmp_path / "w.yaml"), "--deny")
    assert code == 1
    assert [s["container"] for s in r["couldNotStartAgain"]] == ["CronJob shop/j[c]", "Deployment shop/d[c]"]
    assert [s["container"] for s in r["couldNotGoBackTo"]] == ["ReplicaSet shop/d-1[c]"]
