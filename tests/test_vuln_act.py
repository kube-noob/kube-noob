"""`vuln act` (G701) and `vuln rebuild` (G702). scripts/request_rules_test.py asks ModSecurity about the rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.vuln import act
from tests.test_vuln_early import below, rec

Obj = dict[str, Any]
CVE = "CVE-2026-1000"
D = "sha256:" + "a" * 64
BASE_LAYER, OUR_LAYER, OTHER = (f"sha256:{c * 64}" for c in "123")


def hole(cve: str, layer: str, package: str = "ssl", severity: str = "HIGH") -> Obj:
    return {"VulnerabilityID": cve, "PkgName": package, "InstalledVersion": "1", "FixedVersion": "2",
            "Severity": severity, "Layer": {"DiffID": layer}}  # fmt: skip


def scan(at: Path, *holes: Obj, layers: tuple[str, ...] = (BASE_LAYER, OUR_LAYER), name: str = "shop:1",
         ssl: str = "1") -> str:  # fmt: skip
    packages = [{"Name": "ssl", "Version": ssl, "Layer": {"DiffID": layers[0]}},
                {"Name": "app", "Version": "1.0.0", "FilePath": "usr/bin/app", "Layer": {"DiffID": layers[-1]},
                 "Identifier": {"PURL": "pkg:npm/app@1.0.0"}}]  # fmt: skip
    doc = {
        "SchemaVersion": 2, "ArtifactName": name, "ArtifactType": "container_image",
        "CreatedAt": "2026-12-31T00:00:00Z",
        "Metadata": {
            "DiffIDs": list(layers), "RepoDigests": [f"r.example.com/shop@{D}"], "RepoTags": [name],
            "ImageConfig": {"history": [{"created_by": f"step {i}"} for i in range(len(layers))]},
        },
        "Results": [{"Target": "x", "Class": "lang-pkgs", "Type": "node-pkg", "Packages": packages,
                     "Vulnerabilities": list(holes)}],
    }  # fmt: skip
    at.write_text(json.dumps(doc))
    return str(at)


def pods(at: Path) -> str:
    image = f"r.example.com/shop@{D}"
    owner = [{"kind": "ReplicaSet", "name": "web-7d", "controller": True}]
    meta = {"name": "web-7d-x", "namespace": "shop", "labels": {"app": "web", "pod-template-hash": "7d"}}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {**meta, "ownerReferences": owner},
           "spec": {"containers": [{"name": "c", "image": image}]},
           "status": {"phase": "Running", "containerStatuses": [
               {"name": "c", "image": image, "imageID": image, "state": {"running": {}}}]}}  # fmt: skip
    at.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [pod]}))
    return str(at)


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, Obj]:
    code = cli.main(["vuln", *argv, "--format", "json"])
    got = capsys.readouterr()
    return code, json.loads(got.out) if got.out.strip() else {"error": got.err}


def test_from_the_id_to_what_is_to_be_done(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The scanner's report has the hole in the base image, and the record says that our own package has it too."""
    (tmp_path / f"{CVE}.json").write_text(json.dumps(rec(CVE, [below("2.0.0", packageURL="pkg:npm/app")])))
    base = scan(tmp_path / "b.json", layers=(BASE_LAYER,), name="base:1")
    code, r = run(
        capsys, "act", CVE, "-r", scan(tmp_path / "s.json", hole(CVE, BASE_LAYER)), "--base", base,
        "--cve-list", str(tmp_path / f"{CVE}.json"), "--running", pods(tmp_path / "p.json"), "--deny",
        "--request", "path=/x/*", "-o", str(tmp_path / "fix"),
    )  # fmt: skip
    (image,) = r["affected"]
    assert code == 1 and image["workloads"] == ["shop/web"] and image["containers"] == ["shop/web-7d-x[c]"]
    assert [(p["package"], p["saidBy"], p["layer"]["of"]) for p in image["packages"]] == [
        ("ssl", "the scanner's report", "base"), ("app", "the CVE's record", "yours"),
    ]  # fmt: skip
    assert [s["who"] for s in r["do"]] == ["platform", "base image", "application", "platform"]
    assert "cannot start again" in " ".join(r["notDetermined"])
    gate = list(yaml.safe_load_all((tmp_path / "fix" / "gate.yaml").read_text()))
    assert gate[1]["data"] == {f"sha256-{'a' * 64}": f"no;{CVE} in app 1.0.0, ssl 1"}
    assert {d["metadata"]["name"] for d in gate[1:]} == {"kube-noob-cve-2026-1000"}
    rule = yaml.safe_load((tmp_path / "fix" / "istio.yaml").read_text())
    assert rule["spec"]["selector"]["matchLabels"] == {"app": "web"} and rule["metadata"]["namespace"] == "shop"


def test_a_report_that_does_not_list_it_is_no_all_clear(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, r = run(capsys, "act", CVE, "-r", scan(tmp_path / "s.json"))
    assert code == 5 and "too old" in r["notDetermined"][0]
    record = tmp_path / f"{CVE}.json"
    record.write_text(json.dumps(rec(CVE, [below("2.0.0", packageURL="pkg:npm/other")])))
    assert run(capsys, "act", CVE, "-r", scan(tmp_path / "s.json"), "--cve-list", str(record))[0] == 0
    record.write_text(json.dumps(rec("CVE-2026-1001", [below("2.0.0", packageURL="pkg:npm/other")])))
    assert run(capsys, "act", CVE, "-r", scan(tmp_path / "s.json"), "--cve-list", str(tmp_path))[0] == 2


def started(binary: str, pod: str = "web-7d-x", box: str = "c", **more: Any) -> str:
    where = {"namespace": "shop", "name": pod, "container": {"id": "x", "name": box}}
    process = {"exec_id": f"id-{binary}", "binary": binary, "arguments": "", "start_time": "2026-12-31T01:00:00Z",
               "parent_exec_id": "id-/bin/sh", "pod": where}  # fmt: skip
    return json.dumps({"process_exec": {"process": {**process, **more}}})


@pytest.mark.parametrize(
    ("lines", "answer"),
    [
        ([started("/bin/sh"), started("/usr/bin/app")], "yes"),
        ([started("/bin/sh"), started("/usr/bin/other")], "not seen"),
        ([started("/bin/sh"), "{broken"], "not known"),
        ([started("/usr/bin/app", pod="another")], "not known"),
        ([started("/usr/bin/app", box="istio-proxy")], "not known"),
    ],
)
def test_whether_it_ever_ran(lines: list[str], answer: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "e.jsonl").write_text("\n".join(lines))
    report = scan(tmp_path / "s.json", {**hole(CVE, OUR_LAYER, "app"), "PkgPath": "usr/bin/app"})
    args = ["-r", report, "--running", pods(tmp_path / "p.json"), "--events", str(tmp_path / "e.jsonl")]
    _, r = run(capsys, "act", CVE, *args)
    got = r["affected"][0]["packages"][0]["ran"]
    assert got["answer"] == answer
    assert answer != "yes" or (got["startedBy"], got["times"]) == (["/bin/sh"], 1)


@pytest.mark.parametrize(
    "text",
    ["", "path", "path=", "method=POST", "path=*", "path=/*", "header:host=*", "method=GET;query=*",
     "method=post;path=/a", "path=a", "path=/a;path=/b", "cookie=a", "header:=a",
     "header:a b=c", "path=/a\nb"],
)  # fmt: skip
def test_a_request_that_is_not_described_is_refused(text: str) -> None:
    with pytest.raises(act.ActError):
        act.shape(text)


def test_what_istio_cannot_carry_is_said_and_not_written() -> None:
    for text in ("query=*a*", "body=x", "header:X=*a*", "path=/a/*/b"):
        assert act._in_istio(act.shape(text)), text
    for text in ("path=/a/*", "path=*.jsp", "header:X=a*", "path=/a;method=GET"):
        assert not act._in_istio(act.shape(text)), text


def test_a_value_stays_a_value_in_a_rule() -> None:
    rule = act.modsecurity(CVE, [act.shape('header:X=a"b\\c$(*')])
    assert "\\x22" in rule and "\\x5c" in rule and rule.count('"') == 4, rule


def test_which_builds_to_start(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = scan(tmp_path / "old.json", hole("CVE-2026-1", BASE_LAYER), layers=(BASE_LAYER,), name="base:1")
    new = scan(
        tmp_path / "new.json",
        {**hole("CVE-2026-1009", OTHER), "InstalledVersion": "2"},
        layers=(OTHER,),
        name="base:2",
        ssl="2",
    )
    ours = scan(
        tmp_path / "ours.json",
        hole("CVE-2026-1001", BASE_LAYER),
        hole("CVE-2026-1002", OUR_LAYER, "app"),
        name="shop:1",
    )
    apart = scan(tmp_path / "apart.json", layers=(OTHER, OUR_LAYER), name="tool:1")
    code, r = run(capsys, "rebuild", "-r", ours, "-r", apart, "--old", old, "--new", new)
    (build,) = r["builds"]
    assert (code, r["start"], [o["image"] for o in r["notOnIt"]]) == (1, ["shop:1"], ["tool:1"])
    assert [h["cve"] for h in build["gone"]] == ["CVE-2026-1001"] and build["yours"] == 1
    assert [h["cve"] for h in build["new"]] == ["CVE-2026-1009"]
    doc = json.loads(Path(new).read_text())
    doc["Results"][0].pop("Packages")
    doc["Results"][0].pop("Vulnerabilities")
    Path(new).write_text(json.dumps(doc))
    code, r = run(capsys, "rebuild", "-r", ours, "--old", old, "--new", new)
    assert code == 5, "a new base of which nothing was read takes nothing away"


@pytest.mark.parametrize(
    ("path", "program"),
    [
        ("usr/bin/app", True), ("app/server", True), ("opt/x/bin/tool.sh", True), ("app/package-lock.json", False),
        ("usr/lib/libssl.so.3", False), ("usr/lib/python3/yaml/__init__.py", False), ("x.dist-info/METADATA", False),
        ("srv/Gemfile", False),
    ],
)  # fmt: skip
def test_only_a_program_can_be_said_not_to_have_run(path: str, program: bool) -> None:
    from kube_noob import rhacs_run

    seen = rhacs_run.read_processes([started("/bin/other")])
    got = act.ran([path], {("shop/web-7d-x", "c")}, seen)
    assert got["answer"] == ("not seen" if program else "not known"), got


def test_a_rule_finds_every_pod_of_a_workload_and_the_next_one() -> None:
    pods = [{"app": "db", "apps.kubernetes.io/pod-index": str(i), "statefulset.kubernetes.io/pod-name": f"db-{i}",
             "controller-revision-hash": "db-1", "rollouts-pod-template-hash": "6c",
             "zone": str(i % 2)} for i in range(3)]  # fmt: skip
    assert act._common(pods) == {"app": "db"}


def test_a_hole_is_not_gone_while_the_new_base_has_the_same_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = scan(tmp_path / "old.json", layers=(BASE_LAYER,), name="base:1")
    same = scan(tmp_path / "new.json", layers=(OTHER,), name="base:2")
    ours = scan(tmp_path / "ours.json", hole("CVE-2026-1001", BASE_LAYER))
    code, r = run(capsys, "rebuild", "-r", ours, "--old", old, "--new", same)
    assert code == 5 and r["builds"][0]["gone"] == [] and "same version" in r["builds"][0]["unsure"][0]["why"]
    doc = json.loads(Path(same).read_text())
    doc["Results"][0] |= {
        "Class": "os-pkgs",
        "Packages": [{"Name": "musl", "Version": "1", "Layer": {"DiffID": OTHER}}],
    }
    Path(same).write_text(json.dumps(doc))
    code, r = run(capsys, "rebuild", "-r", ours, "--old", old, "--new", same)
    assert code == 5 and "of this kind" in r["builds"][0]["unsure"][0]["why"]
    code, r = run(capsys, "rebuild", "-r", ours, "--old", old, "--new", old)
    assert code == 5 and "it is no new base" in " ".join(r["notDetermined"])
