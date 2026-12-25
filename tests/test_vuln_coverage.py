"""`kube-noob vuln coverage` (G651): which running images no scan covers."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import coverage, reports
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
A, B, C = (f"sha256:{x * 64}" for x in "abc")
WEB = "registry.example.com/web:1.4"


def ago(days: float) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def pod(name: str = "web", image: str = WEB, digest: str = A, **status: Any) -> Obj:
    repo = image.partition("@")[0].rpartition(":")[0] if "@" not in image else image.partition("@")[0]
    said = {"name": "c", "imageID": f"{repo}@{digest}", "containerID": "containerd://1", **status}
    meta = {"name": name, "namespace": "shop"}
    spec = {"containers": [{"name": "c", "image": image}], "nodeName": "n1"}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec,
            "status": {"phase": "Running", "containerStatuses": [said]}}  # fmt: skip


def trivy(digest: str = A, name: str = WEB, days: float = 1, **more: Any) -> Obj:
    repo = name.rpartition(":")[0]
    meta = {"OS": {"Family": "debian", "Name": "13.1"}, "RepoTags": [name], "RepoDigests": [f"{repo}@{digest}"]}
    held = [{"Target": "x", "Class": "os-pkgs", "Type": "debian"}]
    doc = {"SchemaVersion": 2, "CreatedAt": ago(days), "ArtifactName": name, "Metadata": meta, "Results": held}
    return {**doc, **more}


def grype(digest: str = A, days: float = 1, data: float | None = 1, **more: Any) -> Obj:
    target = {"userInput": WEB, "imageID": C, "manifestDigest": digest, "tags": [], "repoDigests": []}
    db = {"status": {"built": ago(data), "valid": True}} if data is not None else {}
    return {"matches": [], "source": {"type": "image", "target": target}, "distro": {"name": "debian", "version": "13"},
            "descriptor": {"name": "grype", "timestamp": ago(days), "db": db}, **more}  # fmt: skip


def run(objects: list[Obj], *docs: Any, accept: Any = (), max_age: int = 7) -> Obj:
    files = [("export.json", load_documents(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects})))]
    held = [(f"r{i}.json", reports.parse(json.dumps(d), f"r{i}.json")) for i, d in enumerate(docs)]
    return coverage.report(files, held, accept, max_age, NOW)


def kinds(r: Obj) -> dict[str, int]:
    return {k: n for k, n in r["counts"].items() if n}


def said(r: Obj) -> str:
    return json.dumps({k: v for k, v in r.items() if k != "limits"})


# -- covered or not ----------------------------------------------------------------------------------------------------


def test_an_image_with_a_fresh_scan_of_its_digest_is_covered() -> None:
    for doc in (trivy(), grype()):
        r = run([pod()], doc)
        assert (kinds(r), r["verdict"], coverage.exit_code(r)) == ({"covered": 1}, "covered", 0), said(r)
    assert "how old its data were" in said(run([pod()], trivy()))
    assert "how old its data were" not in said(run([pod()], grype()))


def test_an_image_nobody_scanned() -> None:
    r = run([pod(), pod("db", "registry.example.com/db:9", B)], trivy())
    assert kinds(r) == {"covered": 1, "never": 1} and coverage.exit_code(r) == 1
    (f,) = r["findings"]
    assert f["severity"] == "high" and "db:9 runs, and no report is of it" in f["title"] and B in f["fix"]
    assert kinds(run([pod()])) == {"never": 1}


def test_a_scan_of_the_tag_only_settles_nothing() -> None:
    r = run([pod()], trivy(B))
    assert kinds(r) == {"open": 1} and coverage.exit_code(r) == 5 and "another digest than the one that runs" in said(r)
    doc = trivy()
    doc["Metadata"]["RepoDigests"] = []
    assert "names the tag and no digest" in said(run([pod()], doc))
    assert kinds(run([pod()], trivy(B), trivy())) == {"covered": 1}


def test_what_names_the_image_counts() -> None:
    node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}, "status": {"images": [
        {"names": [f"registry.example.com/web@{A}", f"registry.example.com/web@{B}", WEB]}]}}  # fmt: skip
    assert kinds(run([pod(), node], trivy(B))) == {"covered": 1}, "the node gives the image both digests"
    assert kinds(run([pod(digest=C)], grype(B))) == {"covered": 1}, "by the image's own id"
    pinned = pod(image=f"registry.example.com/web@{B}")
    assert kinds(run([pinned], trivy(B))) == {"covered": 1}, "the digest it was asked for by"


def test_one_image_in_many_pods_is_one_and_two_builds_are_two() -> None:
    r = run([pod(f"p{i}") for i in range(5)] + [pod("other", digest=B)], trivy())
    assert r["images"] == 2 and r["pods"] == 6 and kinds(r) == {"covered": 1, "open": 1}


# -- when --------------------------------------------------------------------------------------------------------------


def test_a_scan_grows_old() -> None:
    r = run([pod()], trivy(days=8.5))
    assert kinds(r) == {"old": 1} and "2026-12-17, 8 days ago" in said(r)
    assert kinds(run([pod()], trivy(days=6.9))) == {"covered": 1}
    assert kinds(run([pod()], trivy(days=20), max_age=30)) == {"covered": 1}
    assert kinds(run([pod()], trivy(days=90), trivy(days=1))) == {"covered": 1}, "the newest counts"


def test_old_data_make_a_new_scan_old() -> None:
    r = run([pod()], grype(days=0, data=60))
    assert kinds(r) == {"old-data": 1} and "with data of 2026-10-26" in said(r)
    old = grype()
    old["descriptor"]["db"] = {"built": ago(60)}
    assert kinds(run([pod()], old)) == {"old-data": 1}, "Grype before 0.88"


def test_a_time_that_is_missing_or_wrong_is_open() -> None:
    for made in (None, "", "yesterday", "0001-01-01T00:00:00Z", ago(-3), 5):
        assert kinds(run([pod()], trivy(CreatedAt=made))) == {"open": 1}, made
    assert kinds(run([pod()], trivy(CreatedAt="2026-12-24T10:00:00.5+02:00"))) == {"covered": 1}


# -- whether the scanner saw anything ----------------------------------------------------------------------------------


def test_a_scanner_that_read_nothing_is_not_a_clean_image() -> None:
    r = run([pod()], trivy(Metadata={"RepoDigests": [f"x/web@{A}"]}, Results=None))
    assert kinds(r) == {"blind": 1} and r["findings"][0]["severity"] == "high"
    assert "without its vulnerability scanner" in said(run([pod()], trivy(Results=[{"Class": "secret"}])))
    empty = grype(distro={})
    assert kinds(run([pod()], empty)) == {"open": 1}
    empty["descriptor"]["db"]["status"]["valid"] = False
    assert kinds(run([pod()], empty)) == {"blind": 1}
    assert kinds(run([pod()], empty, trivy())) == {"covered": 1}, "another scanner saw it"


def test_a_system_without_advisories() -> None:
    doc = trivy()
    doc["Metadata"]["OS"] = {"Family": "debian", "Name": "10.13", "EOSL": True}
    r = run([pod()], doc)
    assert kinds(r) == {"ended": 1} and "debian 10.13, which gets no more advisories" in said(r)


def test_an_rhacs_image() -> None:
    def of(notes: list[str], components: Any) -> dict[str, int]:
        scan = {"scanTime": ago(1), "operatingSystem": "debian:13", "components": components, "notes": notes}
        return kinds(run([pod()], {"id": A, "name": {"fullName": WEB}, "scan": scan}))

    held = [{"name": "bash", "version": "5"}]
    assert of([], held) == {"covered": 1} and of([], []) == {"blind": 1}
    assert of(["OS_CVES_UNAVAILABLE"], held) == of(["PARTIAL_SCAN_DATA"], held) == {"blind": 1}
    assert of(["OS_CVES_STALE"], held) == {"open": 1}


def test_an_sbom_is_no_scan() -> None:
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": ago(1), "component": {
        "type": "container", "name": WEB, "version": A}},
        "components": [{"type": "library", "name": "bash", "version": "5"}]}  # fmt: skip
    r = run([pod()], bom)
    assert coverage.exit_code(r) == 5 and "an SBOM, or a scan that found none" in said(r)


# -- the Trivy Operator ------------------------------------------------------------------------------------------------


def operator(digest: str = A, days: float = 1, **more: Any) -> Obj:
    report = {
        "updateTimestamp": ago(days),
        "registry": {"server": "registry.example.com"},
        "artifact": {"repository": "web", "tag": "1.4", "digest": digest},
        "os": {"family": "debian", "name": "13.1"},
        "vulnerabilities": [],
    }
    return {"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
            "metadata": {"name": "replicaset-web-c", "namespace": "shop"}, "report": {**report, **more}}  # fmt: skip


def test_the_operators_reports_are_read_from_the_export() -> None:
    assert kinds(run([pod(), operator()])) == {"covered": 1}
    assert kinds(run([pod(), operator(days=30)])) == {"old": 1}
    assert kinds(run([pod(), operator(B)])) == kinds(run([pod(), operator("")])) == {"open": 1}
    assert kinds(run([pod(), operator(os={"family": "debian", "name": "10", "eosl": True})])) == {"ended": 1}
    assert kinds(run([pod(), operator(os={})])) == {"open": 1}
    for broken in ({"report": None}, {"report": []}, {"report": {"artifact": 5}}, {"apiVersion": "other/v1"}):
        assert kinds(run([pod(), {**operator(), **broken}])) == {"never": 1}


# -- the rest ----------------------------------------------------------------------------------------------------------


def test_pods_that_say_nothing_are_open() -> None:
    assert coverage.exit_code(run([pod(imageID="")], trivy())) == 5
    done = pod("job", digest=B)
    done["status"]["phase"] = "Succeeded"
    assert run([pod(), done], trivy())["verdict"] == "covered"
    assert coverage.exit_code(run([operator()])) == 5, "no pod at all"


def test_what_is_accepted_is_that_image() -> None:
    db = pod("db", "registry.example.com/db:9", B)
    first = run([pod(), db], trivy())
    key = first["findings"][0]["acceptAs"]
    assert run([pod(), db], trivy(), accept=[key])["verdict"] == "covered"
    moved = pod("db", "registry.example.com/db:9", C)
    assert coverage.exit_code(run([pod(), moved], trivy(), accept=[key])) == 1
    assert coverage.exit_code(run([pod()], trivy(), accept=["x"])) == 5


def test_a_report_of_something_else_is_a_note() -> None:
    r = run([pod()], trivy(), trivy(C, "registry.example.com/old:1"))
    assert r["verdict"] == "covered" and "1 report(s) are of images that do not run here" in said(r)


def test_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "scans").mkdir()
    fresh = {**trivy(), "CreatedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
    (tmp_path / "scans" / "web.json").write_text(json.dumps(fresh))
    (tmp_path / "pods.json").write_text(json.dumps(pod()))
    given = ["vuln", "coverage", "-f", str(tmp_path / "pods.json")]
    assert main([*given, "-r", str(tmp_path / "scans")]) == 0
    assert "1 images in 1 pods" in capsys.readouterr().out
    assert main(given) == 1
    (tmp_path / "scans" / "bad.json").write_text("{")
    assert main([*given, "-r", str(tmp_path / "scans")]) == 5
    assert main([*given, "-r", str(tmp_path / "scans" / "bad.json")]) == 2
    assert main([*given, "--max-age", "0"]) == 2


def test_hostile_names_stay_out_of_the_terminal() -> None:
    bad = "x\x1b[31m\u202e\nFAKE"
    r = run([pod(bad)], trivy(B, f"registry.example.com/{bad}:1"), accept=[bad])
    for shown in (coverage.text(r), json.dumps(r, ensure_ascii=False)):
        assert not {"\x1b", "\u202e"} & set(shown) and "\nFAKE" not in shown
