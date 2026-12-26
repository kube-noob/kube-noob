"""`kube-noob vuln rollback` (G671): which holes an earlier revision brings back."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import reports, rollback
from kube_noob.yamlio import load_documents
from tests.test_vuln_affected import found, grype, hole
from tests.test_vuln_coverage import NOW, A, B, C, Obj, node, pod, trivy

REPO = "registry.example.com/web"
OLD, NEW = f"{REPO}:1", f"{REPO}:2"
BAD, LOW, BOTH = "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"


def template(image: str, **more: str) -> Obj:
    boxes = [{"name": "c", "image": image}, *({"name": k, "image": v} for k, v in more.items())]
    return {"spec": {"containers": boxes}}


def deployment(image: str = NEW, revision: int = 2, **more: str) -> Obj:
    note = {"deployment.kubernetes.io/revision": str(revision)}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "spec": {"template": template(image, **more)},
            "metadata": {"name": "web", "namespace": "shop", "uid": "u1", "annotations": note}}  # fmt: skip


def replicaset(revision: int, image: str, **more: str) -> Obj:
    owner = {"kind": "Deployment", "name": "web", "uid": "u1", "controller": True}
    return {"apiVersion": "apps/v1", "kind": "ReplicaSet", "spec": {"template": template(image, **more)}, "metadata": {
        "name": f"web-{revision}", "namespace": "shop", "ownerReferences": [owner],
        "annotations": {"deployment.kubernetes.io/revision": str(revision)}}}  # fmt: skip


def package(name: str, version: str) -> Obj:
    return {"Name": name, "Version": version, "SrcName": name}


def old(*holes: Obj, image: str = OLD, digest: str = A, days: float = 1, packages: Any = ()) -> Obj:
    return trivy(digest, image, days, Results=found(*holes, packages=[package("openssl", "3.0.11-1"), *packages]))


def new(*holes: Obj, digest: str = B, days: float = 1) -> Obj:
    return trivy(digest, NEW, days, Results=found(*holes, packages=[package("openssl", "3.0.13-1")]))


WORK = [deployment(), replicaset(2, NEW), replicaset(1, OLD)]


def ask(objects: list[Obj], *docs: Obj, accept: Any = (), tags: bool = True, unfiltered: bool = True) -> Obj:
    """On one linux/amd64 node, unless the objects have nodes of their own."""
    if not any(o.get("kind") == "Node" for o in objects):
        objects = [*objects, node("n1", "amd64")]
    files = [("export.json", load_documents(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects})))]
    held = [(f"r{i}.json", reports.parse(json.dumps(d), f"r{i}.json")) for i, d in enumerate(docs)]
    return rollback.report(files, held, rollback.Asked(tags, unfiltered), accept, NOW)


def why(r: Obj) -> str:
    return " | ".join(x["what"] for x in r["notDetermined"])


def test_a_hole_of_the_old_image_comes_back() -> None:
    r = ask(WORK, old(hole(BAD), hole(LOW, Severity="LOW")), new())
    assert r["verdict"] == "returns" and rollback.exit_code(r) == 1
    f = r["findings"][0]
    assert f["holes"][0] == f"{BAD} (high, openssl 3.0.11-1)" and len(f["holes"]) == 2
    assert "`kubectl rollout undo` of Deployment shop/web" in f["title"]
    assert "delete rs web-1 -n shop" in f["fix"]


def test_one_that_is_there_today_does_not_come_back() -> None:
    assert ask(WORK, old(hole(BOTH)), new(hole(BOTH)))["verdict"] == "nothing-returns"


def test_the_same_package_in_both_is_no_return_whatever_the_reports_say() -> None:
    same = trivy(B, NEW, Results=found(packages=[package("openssl", "3.0.11-1")]))
    assert ask(WORK, old(hole(BAD)), same)["verdict"] == "nothing-returns"


def test_a_later_report_of_the_old_image_knows_more() -> None:
    match = {"vulnerability": {"id": BAD, "severity": "High"},
             "artifact": {"name": "openssl", "version": "3.0.11-1", "type": "deb"}}  # fmt: skip
    first = grype(matches=[match])
    first["source"]["target"] |= {"userInput": OLD}
    second = grype(B, days=5, data=5)
    second["source"]["target"] |= {"userInput": NEW}
    r = ask(WORK, first, second)
    assert r["verdict"] == "not-determined" and "It is the older one" in why(r)
    second = grype(B)
    second["source"]["target"] |= {"userInput": NEW}
    assert ask(WORK, first, second)["verdict"] == "returns"


@pytest.mark.parametrize(
    ("docs", "more", "said"),
    [
        ([new()], {}, "no report is of registry.example.com/web:1"),
        ([old(hole(BAD))], {}, "no report is of registry.example.com/web:2, and it runs now"),
        ([old(), new()], {"tags": False}, "--fixed-tags"),
        ([old(), new()], {"unfiltered": False}, "--unfiltered"),
        ([old(days=60), new()], {}, "scan it again"),
        ([old(), trivy(B, NEW, Results=[])], {}, "and it runs now"),
    ],
)
def test_what_is_not_known_is_no_all_clear(docs: list[Obj], more: Obj, said: str) -> None:
    r = ask(WORK, *docs, **more)
    assert r["verdict"] == "not-determined" and rollback.exit_code(r) == 5
    assert said in why(r)


def test_a_digest_needs_no_word_on_tags() -> None:
    pinned = [deployment(f"{REPO}@{B}"), replicaset(2, f"{REPO}@{B}"), replicaset(1, f"{REPO}@{A}")]
    assert ask(pinned, old(), new(), tags=False)["verdict"] == "nothing-returns"


def test_the_last_revision_is_the_one_undo_takes() -> None:
    works = [deployment(revision=5), replicaset(5, NEW), replicaset(4, NEW), replicaset(3, OLD), replicaset(1, OLD)]
    r = ask(works, old(hole(BAD)), new())
    assert "--to-revision=3" in r["findings"][0]["title"]
    assert "revision 1: 1" in r["findings"][0]["detail"]


def test_files_of_two_moments_are_said_to_be() -> None:
    r = ask([deployment(revision=2), replicaset(2, NEW), replicaset(3, OLD)], old(), new())
    assert r["verdict"] == "not-determined" and "at one moment" in why(r)


def test_a_workload_without_an_earlier_revision_has_none() -> None:
    r = ask([deployment(), replicaset(2, NEW)], new())
    assert r["counts"]["none"] == 1 and r["verdict"] == "nothing-returns"


def test_a_statefulset_keeps_controllerrevisions() -> None:
    owner = {"kind": "StatefulSet", "name": "db", "uid": "u2", "controller": True}
    sts = {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": "db", "namespace": "shop", "uid": "u2"},
           "spec": {"template": template(NEW)}}  # fmt: skip
    kept = [{"apiVersion": "apps/v1", "kind": "ControllerRevision", "revision": n,
             "metadata": {"name": f"db-{n}", "namespace": "shop", "ownerReferences": [owner]},
             "data": {"spec": {"template": template(i) | {"$patch": "replace"}}}}
            for n, i in ((1, OLD), (2, NEW))]  # fmt: skip
    r = ask([sts, *kept], old(hole(BAD)), new())
    assert "of StatefulSet shop/db" in r["findings"][0]["title"]
    assert "revisionHistoryLimit" in r["findings"][0]["fix"]
    r = ask([sts], old(hole(BAD)), new())
    assert r["verdict"] == "not-determined" and "export controllerrevisions too" in why(r)


def test_a_container_that_is_gone_brings_all_of_its_own() -> None:
    side = "registry.example.com/side:1"
    works = [deployment(), replicaset(2, NEW), replicaset(1, NEW, side=side)]
    r = ask(works, old(hole(BAD), image=side, digest=C), new())
    assert r["findings"][0]["holes"] == [f"{BAD} (high, openssl 3.0.11-1)"]


def test_what_runs_is_taken_from_the_pods() -> None:
    p = pod("web-2-x", NEW, C)
    p["metadata"] |= {"labels": {"pod-template-hash": "2"},
                      "ownerReferences": [{"kind": "ReplicaSet", "name": "web-2", "controller": True}]}  # fmt: skip
    r = ask([*WORK, p, node("n1", "amd64")], old(hole(BAD)), new())  # the report is of another digest under the tag
    assert r["verdict"] == "not-determined" and "web:2" in why(r)


def running(name: str, revision: int, image: str, digest: str, node_: str = "n1") -> Obj:
    p = pod(name, image, digest)
    p["spec"]["nodeName"] = node_
    owner = {"kind": "ReplicaSet", "name": f"web-{revision}", "controller": True}
    p["metadata"] |= {"labels": {"pod-template-hash": str(revision)}, "ownerReferences": [owner]}
    return p


def test_a_rollout_that_hangs_leaves_the_old_version_as_what_runs() -> None:
    still = replicaset(1, OLD)
    still["spec"]["replicas"] = 3
    works = [deployment(), replicaset(2, NEW), still, node("n1", "amd64")]
    r = ask([*works, running("web-1-x", 1, OLD, A)], old(hole(BAD)), new())
    assert r["verdict"] == "nothing-returns"
    # Without the pods the template is all there is, and a set with replicas is not to be deleted.
    assert "delete rs" not in ask(works, old(hole(BAD)), new())["findings"][0]["fix"]
    # The new version is what has the hole, and so has an earlier one.
    works = [deployment(revision=3), replicaset(3, f"{REPO}:3"), replicaset(2, NEW), replicaset(1, OLD)]
    r = ask(
        [*works, node("n1", "amd64"), running("web-2-x", 2, NEW, B)],
        old(hole(BAD)),
        new(),
        old(hole(BAD), image=f"{REPO}:3", digest=C),
    )
    assert "--to-revision=1" in r["findings"][0]["title"]


def test_a_newer_date_is_no_return_while_the_package_is_not_fixed() -> None:
    later = old(hole(BAD, FixedVersion="3.0.14-1"))
    r = ask(WORK, later, new(days=6))
    assert r["verdict"] == "not-determined" and "is the older one" in why(r)
    fixed = old(hole(BAD, FixedVersion="3.0.13-1"))
    assert ask(WORK, fixed, new(days=6))["verdict"] == "returns"  # the version says it


def test_a_filter_on_the_report_of_today_is_no_return() -> None:
    r = ask(WORK, old(hole(BAD, FixedVersion="3.0.14-1"), days=2), new(), unfiltered=False)
    assert not r["findings"] and f"{BAD} (high, openssl 3.0.11-1) of" in why(r) and "--unfiltered" in why(r)


def test_what_is_not_known_stays_beside_what_is_accepted() -> None:
    works = [deployment(revision=3), replicaset(3, NEW), replicaset(2, OLD), replicaset(1, f"{REPO}:0")]
    r = ask(works, old(hole(BAD)), new())
    assert r["verdict"] == "returns" and "web:0" in rollback.text(r)
    r = ask(works, old(hole(BAD)), new(), accept=[r["findings"][0]["acceptAs"]])
    assert r["verdict"] == "not-determined"


def test_a_worse_hole_in_an_older_revision_is_asked_about_again() -> None:
    works = [deployment(revision=3), replicaset(3, NEW), replicaset(2, OLD), replicaset(1, f"{REPO}:0")]
    first = ask(works, old(hole(LOW, Severity="LOW")), new(), old(image=f"{REPO}:0", digest=C))
    key = first["findings"][0]["acceptAs"]
    assert (
        ask(works, old(hole(LOW, Severity="CRITICAL")), new(), old(image=f"{REPO}:0", digest=C), accept=[key])[
            "verdict"
        ]
        == "returns"
    )
    r = ask(works, old(hole(LOW, Severity="LOW")), new(), old(hole(BAD), image=f"{REPO}:0", digest=C), accept=[key])
    assert r["verdict"] == "returns"


def test_a_report_of_another_platform_says_nothing_here() -> None:
    works = [*WORK, node("n1", "arm64"), running("web-2-x", 2, NEW, B)]
    r = ask(works, old(), new())
    assert r["verdict"] == "not-determined" and "linux/arm64" in why(r)


def test_a_later_clean_report_of_another_platform_does_not_hide_one() -> None:
    arm = old(days=0)
    arm["Metadata"]["ImageConfig"] = {"architecture": "arm64"}
    works = [*WORK, node("n1", "amd64"), running("web-2-x", 2, NEW, B)]
    assert ask(works, old(hole(BAD)), arm, new())["verdict"] == "returns"


def test_a_digest_that_a_webhook_wrote_into_the_pods_is_what_runs() -> None:
    works = [deployment(), replicaset(2, NEW), replicaset(1, f"{REPO}@{A}"), node("n1", "amd64"),
             running("web-2-x", 2, f"{NEW}@{C}", C)]  # fmt: skip
    r = ask(works, old(hole(BAD)), new(hole(BAD), days=3), trivy(C, f"{REPO}:x", Results=new()["Results"]), tags=False)
    assert r["verdict"] == "returns"


def test_a_tag_that_nobody_vouches_for_is_not_what_runs() -> None:
    r = ask(WORK, old(hole(BAD)), new(), tags=False)
    assert r["verdict"] == "not-determined" and "no pod that says which image runs" in why(r)


def test_an_sbom_is_no_scan_of_what_runs() -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": NEW, "version": B}},
        "components": [{"type": "library", "name": "openssl", "purl": "pkg:deb/debian/openssl@3.0.13-1"}],
    }
    r = ask([*WORK, node("n1", "amd64"), running("web-2-x", 2, NEW, B)], old(hole(BAD)), doc)
    assert r["verdict"] == "not-determined" and "SBOM" in why(r)


def test_a_container_of_another_name_is_held_to_all_of_them() -> None:
    works = [deployment(side="registry.example.com/side:1"), replicaset(2, NEW), replicaset(1, OLD)]
    works[2]["spec"]["template"]["spec"]["containers"][0]["name"] = "app"
    r = ask(works, old(hole(BAD)), new())
    assert r["verdict"] == "not-determined" and "side:1" in why(r)


def test_every_hole_of_an_advisory_counts() -> None:
    def alas(image: str, digest: str, *ids: str) -> Obj:
        doc = grype(digest, matches=[{
            "vulnerability": {"id": f"ALAS-{digest[-1]}", "severity": "High"},
            "relatedVulnerabilities": [{"id": i} for i in ids],
            "artifact": {"name": f"p{digest[-1]}", "version": "1-1", "type": "rpm"}}])  # fmt: skip
        doc["source"]["target"] |= {"userInput": image}
        return doc

    r = ask(WORK, alas(OLD, A, BAD, LOW), alas(NEW, B, BAD))
    assert [h.partition(" ")[0] for h in r["findings"][0]["holes"]] == [LOW]


def test_what_is_passed_over_is_named() -> None:
    mounts = replicaset(1, NEW)
    mounts["spec"]["template"]["spec"]["volumes"] = [{"name": "v", "image": {"reference": "registry.example.com/d:1"}}]
    assert "registry.example.com/d:1" in why(ask([deployment(), replicaset(2, NEW), mounts], new()))
    other = replicaset(1, OLD)
    other["metadata"]["ownerReferences"] = [{"kind": "Rollout", "name": "pay", "controller": True}]
    r = ask([deployment(), replicaset(2, NEW), other], new())
    assert r["verdict"] == "not-determined" and "Rollout pay is of a kind that is not read here" in why(r)


def test_a_paused_one_is_said_to_be() -> None:
    held = deployment()
    held["spec"]["paused"] = True
    assert "rollout resume" in ask([held, *WORK[1:]], old(hole(BAD)), new())["findings"][0]["detail"]


def test_a_pod_on_its_way_out_is_not_what_runs() -> None:
    going = running("web-1-x", 1, OLD, A)
    going["metadata"]["deletionTimestamp"] = "2026-12-25T11:59:00Z"
    works = [*WORK, node("n1", "amd64"), running("web-2-x", 2, NEW, B)]
    assert ask([*works, going], old(hole(BAD)), new())["verdict"] == "returns"
    del going["metadata"]["deletionTimestamp"]
    r = ask([*works, going], old(hole(BAD)), new())
    assert r["verdict"] == "nothing-returns" and "which its template does not name" in str(r["notes"])


def test_a_platform_nobody_says_is_not_the_one_of_the_reports() -> None:
    p = running("web-2-x", 2, NEW, B, node_="n9")
    r = ask([*WORK, p, node("n1", "amd64")], old(), new())
    assert r["verdict"] == "not-determined" and "export the Node objects" in why(r)
    r = ask([*WORK, node("n1", "arm64")], old(), new())  # no pod runs: any of the nodes may take one
    assert r["verdict"] == "not-determined" and "linux/arm64" in why(r)


def test_a_container_that_has_not_started_is_not_its_neighbour() -> None:
    side = "registry.example.com/side:1"
    works = [deployment(side=side), replicaset(2, NEW, side=side), replicaset(1, OLD, side=side), node("n1", "amd64")]
    p = running("web-2-x", 2, NEW, B)
    p["spec"]["containers"] = [{"name": "c", "image": NEW}, {"name": "side", "image": side}]
    p["status"]["containerStatuses"] = [{"name": "c", "imageID": ""}, {"name": "side", "imageID": f"{side[:-2]}@{C}"}]
    beside = trivy(C, side, Results=new()["Results"])
    assert ask([*works, p], old(hole(BOTH)), new(hole(BOTH)), beside)["verdict"] == "nothing-returns"
    beside = trivy(C, side, Results=new(hole(BAD))["Results"])
    assert ask([*works, p], old(hole(BAD)), new(), beside)["verdict"] == "returns"


@pytest.mark.parametrize(
    ("version", "of"), [("3.5.1-1", "openssl"), ("3.0.17-1~deb12u3", "openssl"), ("3.5.1-1", "libssl3t64")]
)
def test_the_fix_of_one_release_is_none_for_the_next(version: str, of: str) -> None:
    was = old(hole(BAD, FixedVersion="3.0.17-1~deb12u3"))
    was["Metadata"]["OS"]["Name"] = "12.5"
    held = trivy(B, NEW, 6, Results=found(packages=[{"Name": of, "Version": version, "SrcName": "openssl"}]))
    r = ask(WORK, was, held)
    assert r["verdict"] == "not-determined" and "is the older one" in why(r)
    held["Metadata"]["OS"]["Name"] = "12.9"
    assert (ask(WORK, was, held)["verdict"] == "returns") is (of == "openssl")


def test_what_is_accepted_as_not_known_names_the_holes() -> None:
    first = ask(WORK, old(hole(LOW, Severity="LOW", FixedVersion="3.0.14-1")), new(days=6))
    row = next(x for x in first["notDetermined"] if LOW in x["what"])
    r = ask(WORK, old(hole(BAD, FixedVersion="3.0.14-1")), new(days=6), accept=[row["acceptAs"]])
    assert r["verdict"] == "not-determined" and BAD in why(r)


def test_a_list_without_one_kind_of_package_does_not_say_it_is_gone() -> None:
    js = {"VulnerabilityID": BAD, "PkgName": "lodash", "InstalledVersion": "4.17.20", "Severity": "HIGH"}
    was = old()
    was["Results"] += found(js, packages=[{"Name": "lodash", "Version": "4.17.20"}], kind="lang-pkgs", of="npm")
    r = ask(WORK, was, new(), unfiltered=False)
    assert r["verdict"] == "not-determined"
    assert ask(WORK, was, new())["verdict"] == "returns"


def test_two_platforms_with_a_digest_each() -> None:
    def arm(doc: Obj, digest: str, name: str) -> Obj:
        doc["Metadata"] |= {"ImageConfig": {"architecture": "arm64"}, "RepoDigests": [f"{name[:-2]}@{digest}"]}
        return doc

    works = [*WORK, node("n1", "amd64"), node("n2", "arm64"), running("web-2-x", 2, NEW, B),
             running("web-2-y", 2, NEW, C, node_="n2")]  # fmt: skip
    r = ask(works, old(), new(), arm(old(), A, OLD), arm(new(), C, NEW))
    assert r["verdict"] == "nothing-returns"
    r = ask(works, old(), new(), arm(old(hole(BAD)), A, OLD), arm(new(), C, NEW))
    assert r["verdict"] == "returns"


def test_a_workload_that_is_there_twice_is_read_once() -> None:
    r = ask([*WORK, deployment()], old(), new())
    assert r["workloads"] == 1 and "twice is read once" in why(r)


def test_an_old_image_of_an_ended_system_is_no_all_clear() -> None:
    was = old()
    was["Metadata"]["OS"]["EOSL"] = True
    r = ask(WORK, was, new())
    assert r["verdict"] == "not-determined" and "gets no more advisories" in why(r)


def test_another_module_stream_has_a_fix_of_its_own() -> None:
    def ubi(name: str, digest: str, version: str, days: float, *holes: Obj) -> Obj:
        doc = trivy(digest, name, days, Results=found(*holes, packages=[package("nodejs", version)], of="redhat"))
        doc["Metadata"]["OS"] = {"Family": "redhat", "Name": "8.9"}
        return doc

    bad = hole(BAD, name="nodejs", version="1:18.19.0-1.module+el8", FixedVersion="1:18.19.2-1.module+el8")
    was = ubi(OLD, A, "1:18.19.0-1.module+el8", 1, bad)
    assert ask(WORK, was, ubi(NEW, B, "1:20.11.1-1.module+el8", 6))["verdict"] == "not-determined"
    assert ask(WORK, was, ubi(NEW, B, "1:18.21.0-1.module+el8", 6))["verdict"] == "not-determined"
    assert ask(WORK, was, ubi(NEW, B, "1:18.19.9-1.module+el8", 6))["verdict"] == "returns"


def test_an_entry_that_is_not_read_is_no_all_clear() -> None:
    r = ask(WORK, old({"VulnerabilityID": BAD, "InstalledVersion": "1"}), new())
    assert r["verdict"] == "not-determined" and "could not be read" in why(r)


def test_a_volume_that_stays_is_no_question() -> None:
    works = [deployment(), replicaset(2, NEW), replicaset(1, OLD)]
    for w in works:
        w["spec"]["template"]["spec"]["volumes"] = [{"name": "v", "image": {"reference": "registry.example.com/d:1"}}]
    assert ask(works, old(), new())["verdict"] == "nothing-returns"


def test_what_is_accepted_is_what_was_seen() -> None:
    key = ask(WORK, old(hole(BAD)), new())["findings"][0]["acceptAs"]
    assert ask(WORK, old(hole(BAD)), new(), accept=[key])["verdict"] == "nothing-returns"
    r = ask(WORK, old(hole(BAD), hole(LOW)), new(), accept=[key])
    assert r["verdict"] == "returns" and "nothing here is accepted" in why(r)


def test_nothing_a_terminal_acts_on() -> None:
    r = ask(WORK, old(hole(BAD, name="a\x1b[2Jb", version="1\n2")), new())
    assert "\x1b" not in rollback.text(r) and "\n2" not in rollback.text(r)


@pytest.mark.parametrize("spoil", [{"spec": None}, {"spec": {"template": {"spec": {"containers": [{"name": 1}]}}}}])
def test_what_cannot_be_read_is_said(spoil: Obj) -> None:
    r = ask([deployment(), replicaset(2, NEW), replicaset(1, OLD) | spoil], old(), new())
    assert r["verdict"] == "not-determined" and "web-1 could not be read" in why(r)
    assert ask([deployment() | spoil], old(), new())["verdict"] == "not-determined"


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "scans").mkdir()
    for n, d in enumerate((old(hole(BAD, FixedVersion="3.0.13-1")), new())):
        (tmp_path / "scans" / f"{n}.json").write_text(json.dumps(d))
    items = [*WORK, node("n1", "amd64")]
    (tmp_path / "e.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    given = ["-f", str(tmp_path / "e.json"), "-r", str(tmp_path / "scans"), "--fixed-tags"]
    assert main(["vuln", "rollback", *given, "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["workload"] == "shop/web"
    assert main(["vuln", "rollback", *given]) == 1
    assert "HIGH" in capsys.readouterr().out
    assert main(["vuln", "rollback", *given, "--max-age", "0"]) == 2
