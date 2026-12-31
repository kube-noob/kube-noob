"""`rhacs bypasses`, `vuln layers` and `rhacs report` (G693, G694, G695)."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, rhacs_bypass, rhacs_report, rhacs_run
from kube_noob.vuln import layers

Obj = dict[str, Any]
KEY = rhacs_bypass.KEY
NOW = dt.datetime(2026, 12, 31, tzinfo=dt.UTC)


def web(value: str | None = None, name: str = "web", space: str = "shop", **pod: Any) -> Obj:
    meta: Obj = {"name": name, "namespace": space}
    if value is not None:
        meta["annotations"] = {KEY: value}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta,
            "spec": {"template": {"spec": {"containers": [{"name": "a", "image": "x:1"}], **pod}}}}  # fmt: skip


def event(at: str, verb: str, user: str = "dana", sent: Any = None, answer: Any = None, **more: Any) -> Obj:
    return {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse", "stage": "ResponseComplete",
            "auditID": f"{at}{verb}", "verb": verb, "user": {"username": user, "groups": more.pop("groups", ["dev"])},
            "objectRef": {"resource": "deployments", "apiGroup": "apps", "namespace": more.pop("space", "shop"),
                          "name": "web", "subresource": more.pop("sub", "")},
            "responseStatus": {"code": more.pop("code", 200)}, "userAgent": "kubectl/v1.35 (linux)",
            "requestReceivedTimestamp": f"2026-12-2{at}:00:00.000000Z",
            **({"requestObject": sent} if sent is not None else {}),
            **({"responseObject": answer} if answer is not None else {}), **more}  # fmt: skip


def note(value: Any) -> Obj:
    return {"metadata": {"annotations": {KEY: value}}}


def bypasses(log: list[Obj] | None = None, objects: Any = (), **more: Any) -> Obj:
    held = rhacs_run.read_policies(rhacs_run.bundled(), only=["Privileged Container", "Docker CIS 5.15*", "Emergency*"])
    return rhacs_bypass.report(held, list(objects), [json.dumps(e) for e in log] if log is not None else None,
                               now=NOW, **more)  # fmt: skip


# -- break-glass


def test_who_set_it_how_long_and_what_was_changed_under_it() -> None:
    log = [event("6T10", "patch", sent=note("INC-1")), event("7T10", "patch", "ci", {"spec": {"replicas": 2}}),
           event("8T10", "patch", "lee", note(None))]  # fmt: skip
    [b] = bypasses(log)["bypasses"]
    assert (b["by"], b["text"], b["hours"], b["endedBy"], b["open"]) == ("dana", "INC-1", 48.0, "lee", False)
    assert b["changesLetThrough"] == 2 and b["changedBy"] == ["ci", "dana"] and b["how"] == "patch with kubectl/v1.35"
    still = bypasses(log[:2])
    assert still["bypasses"][0]["open"] and rhacs_bypass.exit_code(still) == 1


def test_who_changes_something_else_did_not_set_it() -> None:
    full = web("old")
    [b] = bypasses([event("6T10", "update", "ci", full, full)])["bypasses"]
    assert b["by"] is None and b["changedBy"] == ["ci"] and "before the first change" in b["note"]
    [b] = bypasses([event("6T10", "patch", "ci", {"spec": {}}, full)])["bypasses"]
    assert b["by"] is None
    # Known to have been without it: then the update did set it.
    [b] = bypasses([event("6T09", "update", "ci", web(), web()), event("6T10", "update", "eve", full, full)])[
        "bypasses"
    ]
    assert b["by"] == "eve"


@pytest.mark.parametrize("patch", [
    [{"op": "add", "path": "/metadata/annotations/admission.stackrox.io~1break-glass", "value": "x"}],
    [{"op": "add", "path": "/metadata/annotations", "value": {KEY: "x"}}],
    [{"op": "replace", "path": "/metadata", "value": {"annotations": {KEY: "x"}}}],
    note("x"),
])  # fmt: skip
def test_each_kind_of_patch_is_read(patch: Any) -> None:
    [b] = bypasses([event("6T10", "patch", sent=patch)])["bypasses"]
    assert (b["text"], b["by"], b["open"]) == ("x", "dana", True)


def test_what_the_log_does_not_keep_is_not_determined() -> None:
    got = bypasses([event("6T10", "patch")])
    assert got["bypasses"] == [] and "does not hold what was sent" in got["notDetermined"][0]
    assert rhacs_bypass.exit_code(got) == 5
    assert rhacs_bypass.exit_code(bypasses([])) == 5
    assert rhacs_bypass.exit_code(bypasses([event("6T10", "create", sent=web(), answer=web())])) == 0


def test_what_did_not_happen_is_no_bypass() -> None:
    dry = event("6T10", "patch", sent=note("x"), requestURI="/apis/apps/v1/x?dryRun=All")
    assert bypasses([event("6T10", "patch", sent=note("x"), code=403), dry])["bypasses"] == []


def test_it_says_what_the_policies_would_have_said() -> None:
    now = [web("INC-7", hostPID=True)]
    [b] = bypasses(None, now)["bypasses"]
    assert [p["policy"][:15] for p in b["past"]] == ["Docker CIS 5.15"], "and not the policy on the annotation itself"
    assert b["open"] and b["by"] is None and "audit log" in b["note"]
    raw = [{**p, "enforcementActions": ["FAIL_DEPLOYMENT_CREATE_ENFORCEMENT"]} for p in rhacs_run.bundled()]
    held = rhacs_run.read_policies(raw, only=["Docker CIS 5.15*"])
    assert rhacs_bypass.report(held, now, None, now=NOW)["bypasses"][0]["past"][0]["wouldHaveBlocked"]


def test_a_ticket_and_the_names_that_are_never_blocked() -> None:
    got = bypasses([event("6T10", "patch", sent=note("hotfix")), event("6T11", "patch", "lee", note(None))],
                   [web(space="kubeshop")], ticket="^INC-")  # fmt: skip
    assert got["bypasses"][0]["accountedFor"] is False and rhacs_bypass.exit_code(got) == 1
    assert got["namespacesNeverBlocked"] == ["kubeshop"]
    assert rhacs_bypass.system_namespace("openshift-x") and not rhacs_bypass.system_namespace("openshift-operators")
    nodes = bypasses([event("6T10", "create", "system:serviceaccount:openshift-gitops:argo", web(), web())])
    assert nodes["neverAsked"] == [
        {"who": "system:serviceaccount:openshift-gitops:argo", "because": "who asks", "changes": 1}]  # fmt: skip


# -- layers

TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwx12"


def sha(c: str) -> str:
    return "sha256:" + c * 64


def scan(*steps: tuple[str, str], name: str = "r.example/app:1", vulns: Any = (), secrets: Any = None) -> str:
    """Steps are (instruction, layer or "" for an empty one); vulnerabilities (layer, id, package, fix, severity)."""
    held = [c for _, c in steps if c]
    at = {"DiffIDs": [sha(c) for c in held], "ImageConfig": {"history": [
        {"created_by": t, **({} if c else {"empty_layer": True})} for t, c in steps]}}  # fmt: skip
    results: list[Obj] = [{"Class": "os-pkgs", "Target": "x", "Vulnerabilities": [
        {"VulnerabilityID": v, "PkgName": p, "InstalledVersion": "1", "FixedVersion": f, "Severity": s,
         "Layer": {"DiffID": sha(c)}} for c, v, p, f, s in vulns]}]  # fmt: skip
    if secrets is not None:
        results.append({"Class": "secret", "Target": "/app/key", "Secrets": [
            {"RuleID": "aws-key", "Severity": "CRITICAL", "Match": "AKIAX", "StartLine": 3, "Layer": {"DiffID": sha(c)}}
            for c in secrets]})  # fmt: skip
    return json.dumps({"SchemaVersion": 2, "ArtifactName": name, "ArtifactType": "container_image", "Metadata": at,
                       "Results": results})  # fmt: skip


BASE = (("ADD rootfs /", "a"), ('CMD ["sh"]', ""))
OWN = (*BASE, ("RUN apt-get install curl", "b"), ("COPY . /app", "c"))
VULNS = (
    ("a", "CVE-1", "libc", "2", "CRITICAL"),
    ("b", "CVE-2", "curl", "", "HIGH"),
    ("b", "CVE-3", "curl", "3", "LOW"),
)


def look(text: str, base: str | None = None) -> Obj:
    return layers.report(layers.read(text, "x"), layers.read(base, "b") if base else None)


def test_each_vulnerability_stands_at_the_step_that_brought_it_and_says_whose_that_is() -> None:
    got = look(scan(*OWN, vulns=VULNS, secrets="c"), scan(*BASE, name="debian:12"))
    rows = {r["step"]: (r["of"], r["vulnerabilities"], r["fixable"], len(r["secrets"])) for r in got["layers"]}
    assert rows == {1: ("base", 1, 1, 0), 2: ("base", 0, 0, 0), 3: ("yours", 2, 1, 0), 4: ("yours", 0, 0, 1)}
    assert got["baseEnds"] == "known" and got["baseImage"] == "debian:12"
    assert "newer base image" in got["layers"][0]["next"] and "Change this step" in got["layers"][2]["next"]
    assert layers.exit_code(got) == 1


def test_the_end_of_the_base_is_guessed_or_not_known_and_said_to_be() -> None:
    guessed = look(scan(*OWN, vulns=VULNS, secrets=""))
    assert guessed["baseEnds"] == "guessed" and any("a guess" in x for x in guessed["limits"])
    alone = look(scan(("ADD rootfs /", "a"), vulns=VULNS[:1], secrets=""))
    assert alone["baseEnds"] == "unknown" and alone["layers"][0]["of"] == "unknown"
    other = look(scan(*OWN, vulns=VULNS), scan(("ADD other /", "f"), name="alpine:3"))
    assert any("alpine:3 is not the base" in x for x in other["notDetermined"]) and other["baseEnds"] == "guessed"


def test_what_has_no_layer_stands_apart() -> None:
    got = look(scan(*OWN, vulns=[("e", "CVE-9", "x", "2", "HIGH")], secrets=""), scan(*BASE))
    assert got["layers"][-1]["step"] is None and got["summary"]["unplaced"] == 1
    assert any("at no layer" in x for x in got["notDetermined"])
    odd = look(scan(*OWN[:2], ("COPY x", ""), ("RUN y", ""), secrets="").replace('"empty_layer":', '"x":'))
    assert any("not as many as each other" in x for x in odd["notDetermined"]) and layers.exit_code(odd) == 5


def test_no_result_for_secrets_is_not_no_secret() -> None:
    assert any("no result for secrets" in x for x in look(scan(*OWN))["notDetermined"])


@pytest.mark.parametrize("step", [
    f"RUN |1 PIP_TOKEN={TOKEN} /bin/sh -c pip install x # buildkit", f"|1 PIP_TOKEN={TOKEN} /bin/sh -c make",
    f"ENV GITHUB_TOKEN={TOKEN}", f"/bin/sh -c #(nop)  ENV API_KEY={TOKEN}", f"RUN curl -H 'x: {TOKEN}' https://a.b",
])  # fmt: skip
def test_a_credential_in_a_build_step_is_told_and_never_printed(step: str) -> None:
    got = look(scan(*BASE, (step, "b")))
    assert TOKEN not in json.dumps(got) and TOKEN[8:20] not in json.dumps(got) and got["summary"]["secrets"] == 1


def test_the_report_of_rhacs_is_read() -> None:
    doc = {"id": sha("9"), "name": {"fullName": "q.io/a:1"},
           "metadata": {"layerShas": [sha("a"), sha("b")], "v1": {"layers": [
               {"instruction": "ADD", "value": "rootfs /"}, {"instruction": "CMD", "value": '["sh"]', "empty": True},
               {"instruction": "RUN", "value": "apt-get install curl"}]}},
           "scan": {"components": [
               {"name": "curl", "version": "1", "layerIndex": 2, "vulns": [
                   {"cve": "CVE-2", "severity": "IMPORTANT_VULNERABILITY_SEVERITY", "fixedBy": "2"}]},
               {"name": "jar", "version": "1", "vulns": [{"cve": "CVE-3", "severity": "UNKNOWN"}]}]}}  # fmt: skip
    got = look(json.dumps(doc))
    assert [(r["step"], r["vulnerabilities"]) for r in got["layers"]] == [(1, 0), (2, 0), (3, 1), (None, 1)]
    assert got["layers"][2]["instruction"] == "RUN apt-get install curl" and got["layers"][2]["of"] == "yours"


def test_what_is_no_report_of_an_image_is_refused() -> None:
    for text in ("{}", "[]", "x", scan(*OWN).replace("container_image", "filesystem")):
        with pytest.raises(layers.LayerError):
            layers.read(text, "x")


# -- the report


def made(objects: Any = (), images: Any = (), log: list[Obj] | None = None) -> Obj:
    held = rhacs_run.read_policies(rhacs_run.bundled(), only=["Privileged Container", "Docker CIS 5.15*"])
    lines = [json.dumps(e) for e in log] if log is not None else None
    return rhacs_report.build(held, list(objects), list(images), lines, now=NOW)


def test_the_page_begins_with_what_to_do_and_each_thing_leads_to_its_evidence() -> None:
    image = look(scan(*OWN, vulns=VULNS, secrets="c"), scan(*BASE))
    r = made([web("x", hostPID=True)], [image], [event("6T10", "patch", sent=note("x"))])
    page = rhacs_report.html(r, "1")
    assert [x["do"].split()[0] for x in r["doFirst"]] == ["Take", "Replace", "Use", "Update", "Fix"]
    for at in re.findall(r'href="#([\w-]+)"', page):
        assert f'id="{at}"' in page, at
    assert page.index("Do these first") < page.index("Break-glass: who") < page.index("What was not checked")
    assert "1 of 1 workload breaks a policy" in page


def test_the_page_loads_nothing_and_holds_no_time_as_a_machine_writes_it() -> None:
    page = rhacs_report.html(made([web("x")], [look(scan(*OWN))], [event("6T10", "patch", sent=note("x"))]))
    assert not re.search(r"<script|<link|<img|src=|@import|url\(|https?://", page)
    assert "26 Dec 2026, 10:00 UTC" in page and not re.search(r"\d\dT\d\d:", page)


def test_what_is_not_known_is_not_written_as_nought() -> None:
    page = rhacs_report.html(made([web("x")]))
    assert 'data-label="Changes let through" class=n><div>Not known</div>' in page
    assert "No scan was given" in page and "No audit log was given" in page
    assert "not everything was checked" in rhacs_report.html(made([web()]))


def test_text_from_a_cluster_is_text() -> None:
    nasty = '<script>alert(1)</script>"&'
    page = rhacs_report.html(made([web(nasty, hostPID=True)], [look(scan(*BASE, (nasty, "b"), vulns=[
        ("b", nasty, nasty, nasty, "HIGH")], name=nasty))]))  # fmt: skip
    assert "<script" not in page and "&lt;script&gt;" in page


def test_a_long_list_of_one_kind_does_not_hide_the_others() -> None:
    r = made([web("x", f"w{i}", hostPID=True) for i in range(9)])
    does = [x["do"] for x in r["doFirst"]]
    assert does[1] == "Take break-glass off 8 more workloads" and does[2].startswith("Fix")


def test_the_tables_have_every_row_and_no_formula(tmp_path: Path) -> None:
    image = look(scan(*OWN, vulns=[*VULNS, ("b", "CVE-4", "=cmd|'/c calc'!A1", "2", "LOW")], secrets="c"))
    r = made([web("@SUM(A1)", hostPID=True)], [image])
    out = {k: list(csv.reader(io.StringIO(v))) for k, v in rhacs_report.tables(r).items()}
    assert {k: len(v) - 1 for k, v in out.items() if k != "not-checked.csv"} == {
        "policies.csv": 1, "break-glass.csv": 1, "vulnerabilities.csv": 4, "secrets.csv": 1}  # fmt: skip
    assert not any(c[:1] in ("=", "@", "+") for rows in out.values() for row in rows for c in row)
    rhacs_report.write_tables(r, str(tmp_path / "t"))
    with pytest.raises(FileExistsError, match="nothing is overwritten"):
        rhacs_report.write_tables(r, str(tmp_path / "t"))


def test_the_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "w.yaml").write_text(yaml.safe_dump(web("INC-1", hostPID=True)))
    (tmp_path / "s.json").write_text(scan(*OWN, vulns=VULNS))
    w, s, page = (str(tmp_path / x) for x in ("w.yaml", "s.json", "r.html"))
    assert cli.main(["rhacs", "bypasses", "-f", w, "--format", "text"]) == 1
    assert "OPEN: Deployment/web in shop" in capsys.readouterr().out
    assert cli.main(["vuln", "layers", "-r", s, "--format", "text"]) == 1
    assert "step 3 (yours): RUN apt-get install curl" in capsys.readouterr().out
    assert (
        cli.main(["rhacs", "report", "-f", w, "-r", s, "-o", page, "--csv", str(tmp_path / "t"), "--format", "text"])
        == 1
    )
    assert capsys.readouterr().out.count("wrote ") == 6 and "<!doctype html>" in Path(page).read_text()
    assert cli.main(["rhacs", "bypasses"]) == 2 and cli.main(["rhacs", "bypasses", "-f", w, "--ticket", "("]) == 2
    assert cli.main(["vuln", "layers", "-r", w]) == 2


# -- what a second red team found (31 December 2026)


def test_the_order_of_the_files_changes_nothing() -> None:
    log = [event("1T10", "create", "alice", web(), web()), event("6T10", "patch", "bob", note("x"))]
    for lines in (log, log[::-1]):
        got = bypasses(lines)
        assert [(b["by"], b["open"]) for b in got["bypasses"]] == [("bob", True)] and rhacs_bypass.exit_code(got) == 1


def test_only_a_dry_run_is_a_dry_run() -> None:
    e = event("6T10", "patch", sent=note("x"), requestURI="/apis/x?fieldManager=dryRun=1")
    assert bypasses([e])["summary"]["open"] == 1


def test_a_deletion_by_selector_ends_nothing_for_certain() -> None:
    log = [event("6T10", "patch", sent=note("x")),
           event("7T10", "deletecollection", "mallory", requestURI="/apis/x?labelSelector=a%3Db")]  # fmt: skip
    got = bypasses(log)
    assert got["bypasses"][0]["open"] and any("a selector finds" in x for x in got["notDetermined"])
    del log[1]["requestURI"]
    assert bypasses(log)["bypasses"][0]["whyEnded"] == "the workload was deleted"


def test_workloads_whose_name_the_log_does_not_hold_are_not_one() -> None:
    def made(at: str, value: str | None) -> Obj:
        body = web(value)
        body["metadata"] = {k: v for k, v in body["metadata"].items() if k != "name"} | {"generateName": "job-"}
        e = event(at, "create", sent=body)
        del e["objectRef"]["name"]
        return e

    got = bypasses([made("6T10", "x"), made("7T10", None)])
    assert [(b["workload"], b["open"]) for b in got["bypasses"]] == [("Deployment/job-* (request 0)", True)]


def test_a_log_without_a_change_or_an_answer_is_no_verdict() -> None:
    assert rhacs_bypass.exit_code(bypasses([event("6T10", "get")])) == 5
    got = bypasses([event("6T10", "patch", sent=note("x"), stage="RequestReceived")])
    assert any("no answer" in x for x in got["notDetermined"]) and rhacs_bypass.exit_code(got) == 5


@pytest.mark.parametrize(("patch", "dark"), [
    ([{"op": "test", "path": "/metadata/annotations/admission.stackrox.io~1break-glass", "value": "x"}], False),
    ([{"op": "copy", "from": "/spec/template/metadata/annotations", "path": "/metadata/annotations"}], True),
    ([{"op": "move", "from": "/metadata/annotations", "path": "/metadata/labels"}], True),
    ([{"op": "copy", "from": "/spec/replicas", "path": "/spec/minReadySeconds"}], False),
])  # fmt: skip
def test_a_step_of_a_patch_that_says_no_value_gives_none(patch: Any, dark: bool) -> None:
    got = bypasses([event("6T10", "patch", "innocent", patch)])
    assert got["bypasses"] == [] and bool(got["notDetermined"]) is dark


def test_a_scale_in_between_does_not_lose_who_set_it() -> None:
    log = [event("6T09", "create", "ci", web(), web()), event("6T10", "update", "ci", {}, sub="scale"),
           event("6T11", "update", "eve", web("x"), web("x"))]  # fmt: skip
    assert bypasses(log)["bypasses"][0]["by"] == "eve"


def test_an_open_one_lasts_as_long_as_the_evidence() -> None:
    [b] = bypasses([event("6T10", "patch", sent=note("x")), event("7T10", "get")])["bypasses"]
    assert (b["hours"], b["atLeast"]) == (24.0, True)


def test_what_a_pod_of_a_workload_says_is_not_looked_at() -> None:
    pod = web("x")
    pod["metadata"]["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "r"}]
    assert bypasses([event("6T10", "create", sent=pod, answer=pod)], [pod])["bypasses"] == []


def test_an_annotation_without_a_value_counts() -> None:
    o = web("")
    o["metadata"]["annotations"][KEY] = None
    assert bypasses(None, [o])["summary"]["open"] == 1


@pytest.mark.parametrize("results", [None, [], "oops", [{"Class": "secret", "Target": "x"}],
                                     [{"Class": "os-pkgs", "Vulnerabilities": "oops"}]])  # fmt: skip
def test_a_scan_that_looked_at_nothing_is_not_a_clean_image(results: Any) -> None:
    doc = {**json.loads(scan(*OWN)), "Results": results}
    got = look(json.dumps(doc), scan(*BASE))
    assert layers.exit_code(got) == 5 and not got["looked"]
    page = rhacs_report.html(made([web()], [got]))
    assert "No vulnerability and no secret" not in page and "does not say that it looked" in page
    assert "it is not known whether any package" in page or "cannot be read" in page


def test_a_clean_image_that_was_looked_at_is_clean() -> None:
    doc = json.loads(scan(*OWN, secrets=""))
    doc["Results"][0]["Packages"] = [{"Name": "libc", "Version": "1", "Layer": {"DiffID": sha("a")}}]
    assert layers.exit_code(look(json.dumps(doc), scan(*BASE))) == 0


@pytest.mark.parametrize("step", [
    "|1 NEXUS_AUTH=Basic hunter2Secret /bin/sh -c mvn package",
    "RUN |1 A=x hunter2Secret /bin/bash -euo pipefail -c make",
    "|1 A=hunter2Secret something", "RUN curl -u admin:hunter2Secret https://a",
    "RUN git clone https://me:hunter2Secret@a.b/c",
    "RUN curl -H 'Authorization: Bearer hunter2Secret' https://a", "RUN export AUTH=hunter2Secret && make",
    "RUN cat > ~/.netrc <<EOF\nmachine a login b password hunter2Secret\nEOF", "ENV DB_PWD=hunter2Secret",
])  # fmt: skip
def test_credentials_in_other_shapes_are_left_out(step: str) -> None:
    said = look(scan(*BASE, (step, "b")))["layers"][2]["instruction"]
    assert "hunter2Secret" not in said and said.startswith(("RUN", "ENV"))


def test_an_uneven_history_gives_no_owner() -> None:
    got = look(scan(*OWN, vulns=VULNS).replace('"empty_layer": true', '"x": 1'))
    assert got["baseEnds"] == "unknown" and got["summary"]["yours"] == got["summary"]["base"] == 0


def test_a_guess_is_hedged_where_somebody_acts_on_it() -> None:
    assert "guess" in look(scan(*OWN, vulns=VULNS))["layers"][0]["next"]
    r = made([], [look(scan(*OWN, vulns=VULNS))])
    assert any("guess" in x["why"] for x in r["doFirst"] if "base image" in x["do"])


def test_one_vulnerability_in_three_places_is_three() -> None:
    doc = json.loads(scan(*OWN, vulns=[("b", "CVE-1", "log4j", "2", "HIGH")] * 3))
    for i, v in enumerate(doc["Results"][0]["Vulnerabilities"]):
        v["PkgPath"] = f"app/{i}.jar"
    assert look(json.dumps(doc))["summary"]["vulnerabilities"] == 3


def test_a_pattern_for_tickets_cannot_hang() -> None:
    assert bypasses(None, [web("a" * 40 + "!")], ticket="^(a+)+$")["summary"]["withoutTicket"] == 1
