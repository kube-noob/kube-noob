"""`kube-noob vuln sbom-diff` (G667): what a new release brings, from two SBOMs."""

from __future__ import annotations

import json
import random
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import reports, sbom_diff

Obj = dict[str, Any]
A, B = "a" * 64, "b" * 64


def cdx(*packages: Any, tool: str | None = "syft", image: str = "registry.example.com/shop:1", **more: Any) -> Obj:
    """Each package is (purl) or (purl, sha256)."""
    rows = []
    for one in packages:
        purl, digest = one if isinstance(one, tuple) else (one, "")
        made = reports.parse_purl(purl)
        assert made
        row = {
            "type": "library",
            "name": made.name,
            "version": made.version,
            "purl": purl,
            "bom-ref": f"{purl}#{len(rows)}",
        }
        rows.append({**row, **({"hashes": [{"alg": "SHA-256", "content": digest}]} if digest else {})})
    meta: Obj = {"component": {"type": "container", "name": image}}
    if tool:
        meta["tools"] = {"components": [{"type": "application", "name": tool, "version": "1"}]}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": meta, "components": rows, **more}


def spdx(*packages: Any, tool: str = "syft-1.9.0") -> Obj:
    rows = []
    for one in packages:
        purl, digest = one if isinstance(one, tuple) else (one, "")
        made = reports.parse_purl(purl)
        assert made
        refs = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]
        row = {"name": made.name, "versionInfo": made.version, "SPDXID": f"SPDXRef-{len(rows)}", "externalRefs": refs}
        rows.append({**row, **({"checksums": [{"algorithm": "SHA256", "checksumValue": digest}]} if digest else {})})
    made_by = {"creators": [f"Tool: {tool}", "Organization: x"], "created": "2026-01-01T00:00:00Z"}
    return {"spdxVersion": "SPDX-2.3", "name": "shop", "creationInfo": made_by, "packages": rows}


def ask(old: Obj, new: Obj, accept: Any = ()) -> Obj:
    a, b = (sbom_diff.read(n, json.dumps(x)) for n, x in (("old", old), ("new", new)))
    return sbom_diff.report(a, b, accept)


def names(r: Obj, kind: str) -> list[str]:
    return [f"{p['name']} {p['before']}>{p['after']}" for p in r["packages"][kind]]


def keys(r: Obj, part: str) -> set[str]:
    return {x["acceptAs"].partition("@")[0] for x in r[part]}


@pytest.mark.parametrize("make", [cdx, spdx])
def test_what_was_added_removed_and_made_newer(make: Any) -> None:
    old = make("pkg:deb/debian/libc6@2.36-9", "pkg:deb/debian/curl@7.88.1-10", "pkg:npm/%40scope/a@1.9.0")
    new = make("pkg:deb/debian/libc6@2.36-9", "pkg:pypi/requests@2.32.0", "pkg:npm/%40scope/a@1.10.0",
               "pkg:deb/debian/zlib1g@1.2.13")  # fmt: skip
    r = ask(old, new)
    assert r["verdict"] == "ok"
    assert names(r, "added") == ["deb zlib1g >1.2.13", "pypi requests >2.32.0"]
    assert names(r, "removed") == ["deb curl 7.88.1-10>"]
    assert names(r, "newer") == ["npm @scope/a 1.9.0>1.10.0"]
    assert "the same packages" in sbom_diff.text(ask(old, old))


@pytest.mark.parametrize(("old", "new"), [
    ("pkg:deb/debian/a@1.0-2", "pkg:deb/debian/a@1.0~rc1-1"),
    ("pkg:rpm/redhat/a@3.0.7-24.el9", "pkg:rpm/redhat/a@3.0.7-3.el9"),
    ("pkg:apk/alpine/a@1.2.3-r10", "pkg:apk/alpine/a@1.2.3-r9"), ("pkg:npm/a@1.10.0", "pkg:npm/a@1.9.9"),
    ("pkg:pypi/a@2.0", "pkg:pypi/a@2.0rc1"), ("pkg:golang/x/a@v1.2.0", "pkg:golang/x/a@v1.2.0-rc.1"),
    ("pkg:cargo/a@0.10.0", "pkg:cargo/a@0.9.0"), ("pkg:maven/g/a@2.17.1", "pkg:maven/g/a@2.9.10"),
])  # fmt: skip
def test_a_package_that_went_back(old: str, new: str) -> None:
    r = ask(cdx(old), cdx(new))
    assert (r["verdict"], keys(r, "findings")) == ("at-risk", {"older"})
    assert ask(cdx(old), cdx(new), [r["findings"][0]["acceptAs"]])["verdict"] == "ok"
    assert ask(cdx(new), cdx(old))["verdict"] == "ok"


def test_an_order_nobody_told_us_is_not_guessed() -> None:
    r = ask(cdx("pkg:maven/g/a@1.0.Final"), cdx("pkg:maven/g/a@1.0.Beta2"))
    assert (r["verdict"], keys(r, "notDetermined")) == ("not-determined", {"order"})


def test_several_versions_beside_each_other() -> None:
    old = cdx("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3", "pkg:npm/ms@2.1.3")
    assert ask(old, cdx("pkg:npm/ms@2.1.3", "pkg:npm/ms@2.0.0"))["verdict"] == "ok"
    assert names(ask(old, cdx("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.1")), "older") == ["npm ms 2.0.0, 2.1.3>2.0.0, 2.1.1"]
    assert names(ask(old, cdx("pkg:npm/ms@2.1.3")), "removed") == ["npm ms 2.0.0, 2.1.3>2.1.3"]


@pytest.mark.parametrize(("before", "after", "verdict"), [
    (["4.3.4"], ["4.3.5", "2.6.9"], "ok"), (["4.3.4"], ["4.3.4", "2.6.9"], "ok"),
    (["2.6.9", "4.3.5"], ["4.3.5"], "ok"), (["2.6.9", "4.3.5"], ["4.3.4"], "at-risk"),
    (["2.6.9", "4.3.5"], ["2.6.9"], "not-determined"), (["2.6.9", "4.3.5"], ["2.6.8", "4.3.5"], "at-risk"),
    (["2.6.9", "4.3.5"], ["2.6.10", "4.3.4"], "at-risk"), (["4.3.5"], ["4.3.4", "2.6.9"], "at-risk"),
    (["3.2.7", "4.3.4"], ["2.6.9", "4.3.5"], "not-determined"), (["4.17.21"], ["4.17.4", "5.0.0"], "not-determined"),
    (["2.6.9", "4.3.5"], ["2.6.8", "4.3.5", "5.0.0"], "not-determined"), (["4.3.5"], ["2.6.9"], "at-risk"),
    (["4.3.5", "4.3.4"], ["4.3.3"], "at-risk"), (["4.3.5", "4.3.1"], ["4.3.4", "4.3.2"], "not-determined"),
    (["0.5.2"], ["0.4.9", "0.5.3"], "ok"), (["5.0.0", "6.0.0"], ["4.0.0", "6.0.0"], "not-determined"),
    (["3.2.7", "4.3.5"], ["2.6.9", "4.3.5"], "not-determined"),
    (["0.5.21", "1.0.0"], ["0.4.9", "1.0.0"], "not-determined"),
    (["2.6.9", "4.3.5"], ["3.2.7", "4.3.5"], "ok"),
])  # fmt: skip
def test_which_copy_became_which(before: list[str], after: list[str], verdict: str) -> None:
    old, new = (cdx(*(f"pkg:npm/debug@{v}" for v in held)) for held in (before, after))
    assert ask(old, new)["verdict"] == verdict


@pytest.mark.parametrize(("old", "new"), [
    ("pkg:golang/x/a@v1.30.0%2Bk3s2", "pkg:golang/x/a@v1.30.0%2Bk3s1"),
    ("pkg:cargo/openssl-src@111.28.2%2B1.1.1w", "pkg:cargo/openssl-src@111.28.2%2B1.1.1a"),
])  # fmt: skip
def test_what_has_no_order_is_not_called_newer(old: str, new: str) -> None:
    assert keys(ask(cdx(old), cdx(new)), "notDetermined") == {"order"}


def test_go_toolchains_and_common_endings_have_an_order() -> None:
    for ecosystem, rising in (("golang", ["go1.21", "go1.22rc1", "go1.22", "go1.22.1"]), ("golang", ["1.22", "1.22.1"]),
                              ("maven", ["31.1-jre", "33.0-jre"]), ("maven", ["5.3.9.RELEASE", "5.3.10.RELEASE"]),
                              ("nuget", ["1.0.0-beta.2", "1.0.0", "1.0.0.1"])):  # fmt: skip
        assert [sbom_diff.compare(ecosystem, b, a) for a, b in pairwise(rising)] == [1] * (len(rising) - 1)
    assert sbom_diff.compare("maven", "31.1-jre", "31.1-android") is None


# -- names, groups, epochs and processors -----------------------------------------------------------------------------


def test_another_distribution_and_a_lost_package_url_do_not_hide_an_older_version() -> None:
    r = ask(cdx("pkg:deb/debian/openssl@3.0.15-1"), cdx("pkg:deb/ubuntu/openssl@3.0.2-1"))
    assert keys(r, "findings") == {"older"} and keys(r, "notDetermined") == {"system:deb"}
    bare = cdx("pkg:npm/a@1.0.0", "pkg:npm/left@1.0.0")
    del bare["components"][1]["purl"]
    r = ask(cdx("pkg:npm/a@1.0.0", "pkg:npm/left@2.0.0"), bare)
    assert keys(r, "notDetermined") == {"moved"}


def test_the_group_counts_without_a_package_url() -> None:
    def two(a: str, b: str) -> Obj:
        o = cdx("pkg:npm/x@1.0.0")
        o["components"] = [
            {"type": "library", "group": g, "name": "core", "version": v} for g, v in (("a", a), ("b", b))
        ]
        return o

    assert keys(ask(two("2.0", "1.0"), two("1.0", "2.0")), "findings") == {"older"}


def test_an_epoch_that_stands_only_in_the_package_url() -> None:
    low, high = cdx("pkg:deb/debian/a@9.0-1"), cdx("pkg:deb/debian/a@1.0-1?epoch=1")
    assert ask(low, high)["verdict"] == "ok" and keys(ask(high, low), "findings") == {"older"}


def test_each_processor_is_held_to_itself() -> None:
    old = cdx("pkg:deb/debian/a@2?arch=amd64", "pkg:deb/debian/a@1?arch=i386")
    new = cdx("pkg:deb/debian/a@1?arch=amd64", "pkg:deb/debian/a@2?arch=i386")
    assert names(ask(old, new), "older") == ["deb a:amd64 2>1"]
    assert ask(cdx("pkg:deb/debian/a@1?arch=all"), cdx("pkg:deb/debian/a@2?arch=amd64"))["verdict"] == "ok"


# -- everything that is listed counts ---------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["container", "firmware", "Library", "machine-learning-model", "platform", "nonsense"])
def test_no_type_is_passed_over(kind: str) -> None:
    def one(version: str) -> Obj:
        return {**cdx(), "components": [{"type": kind, "name": "x", "version": version}]}

    assert keys(ask(one("2.0"), one("1.0")), "findings") == {"older"}


def test_no_depth_is_passed_over() -> None:
    def deep(version: str, in_the_top: bool) -> Obj:
        held: Obj = {"type": "library", "name": "x", "version": version}
        for n in range(30):
            held = {"type": "library", "name": f"n{n}", "version": "1.0", "components": [held]}
        o = cdx("pkg:npm/a@1.0.0")
        if in_the_top:
            o["metadata"]["component"]["components"] = [held]
        else:
            o["components"].append(held)
        return o

    for top in (True, False):
        assert keys(ask(deep("2.0", top), deep("1.0", top)), "findings") == {"older"}


def test_files_are_counted_and_told() -> None:
    o = {**cdx("pkg:npm/a@1.0.0")}
    o["components"].append({"type": "file", "name": "/bin/x", "hashes": [{"alg": "SHA-256", "content": A}]})
    assert any("single files are listed too, 1 and 1" in n for n in ask(o, o)["notes"])


def test_what_packages_were_found_in_is_no_package() -> None:
    o = cdx("pkg:npm/a@1.0.0")
    o["components"].append({"type": "application", "name": "app/package-lock.json"})
    assert ask(o, o)["verdict"] == "ok"


def test_a_version_that_is_gone_is_asked_about() -> None:
    old, new = cdx("pkg:npm/a@1.0.0"), cdx("pkg:npm/a@1.0.0")
    old["components"].append({"type": "application", "name": "openssl", "version": "3.0.15"})
    new["components"].append({"type": "application", "name": "openssl"})
    assert "bare:new" in keys(ask(old, new), "notDetermined")


def test_containers_and_files_with_a_version_are_compared() -> None:
    def boxes(version: str) -> Obj:
        o = spdx("pkg:npm/a@1.0.0")
        for n, v in (("main", "1"), ("side", version)):
            o["packages"].append({"name": n, "SPDXID": n, "versionInfo": v, "primaryPackagePurpose": "CONTAINER"})
        return {**o, "documentDescribes": ["main"]}

    assert keys(ask(boxes("2.0"), boxes("1.0")), "findings") == {"older"}

    def file(version: str) -> Obj:
        o = cdx("pkg:npm/a@1.0.0")
        o["components"].append({"type": "file", "name": "openssl", "version": version})
        return o

    assert keys(ask(file("3.0.15"), file("1.0.0")), "findings") == {"older"}


def test_go_writes_its_own_version_in_two_ways() -> None:
    o = cdx("pkg:golang/stdlib@1.22.1")
    o["components"][0]["version"] = "go1.22.1"
    assert ask(o, o)["verdict"] == "ok"


def test_packages_of_one_last_name_are_not_one() -> None:
    old = cdx("pkg:npm/a@1.0.0", "pkg:golang/github.com/x/grpc-gateway/v2@v2.16.0", "pkg:npm/%40types/uuid@9.0.8")
    new = cdx("pkg:npm/a@1.0.0", "pkg:golang/github.com/y/xxhash/v2@v2.2.0", "pkg:npm/uuid@9.0.1")
    assert ask(old, new)["verdict"] == "ok"


def test_several_processors_that_became_others() -> None:
    old = cdx("pkg:deb/debian/a@2?arch=amd64", "pkg:deb/debian/a@2?arch=i386")
    assert keys(ask(old, cdx("pkg:deb/debian/a@1?arch=all")), "findings") == {"older"}


def test_many_versions_take_no_time() -> None:
    bare = cdx(*[f"pkg:npm/a@1.0.{n}" for n in range(6000)])
    for c in bare["components"]:
        del c["purl"]
    assert ask(cdx(*[f"pkg:npm/a@2.0.{n}" for n in range(6000)]), bare)["verdict"] == "not-determined"


def test_a_version_the_tool_did_not_know_is_none() -> None:
    for word in ("NOASSERTION", "UNKNOWN", "(devel)"):
        o = cdx("pkg:npm/a")
        o["components"][0]["version"] = word
        assert "no-version:new" in keys(ask(o, o), "notDetermined")
        o["components"][0]["purl"] = f"pkg:npm/a@{word}"
        assert "no-version:new" in keys(ask(o, o), "notDetermined")
    o = cdx("pkg:npm/a@1.0.0")
    o["components"][0]["version"] = "2.0.0"
    assert "two-versions:new" in keys(ask(o, o), "notDetermined")


def test_two_lists_in_the_wrong_order() -> None:
    old, new = cdx("pkg:npm/a@1.0.0"), cdx("pkg:npm/a@1.0.0")
    old["metadata"]["component"]["version"], new["metadata"]["component"]["version"] = "2.4", "2.3"
    assert keys(ask(old, new), "notDetermined") == {"itself"} and ask(new, old)["verdict"] == "ok"


def test_only_sboms_are_read() -> None:
    for o in ({"SchemaVersion": 2, "ArtifactName": "x", "Results": []}, {"matches": [], "source": {}}, [1], {}):
        with pytest.raises(reports.ReportError):
            sbom_diff.read("x", json.dumps(o))


def test_a_long_name_of_a_tool_takes_no_time() -> None:
    assert ask(spdx("pkg:npm/a@1.0.0", tool="x" + "-1" * 400_000 + "!"), spdx("pkg:npm/a@1.0.0"))["verdict"] != "ok"


def test_one_package_under_two_spellings_of_pypi() -> None:
    assert ask(cdx("pkg:pypi/Ruamel.Yaml@1.0"), cdx("pkg:pypi/ruamel-yaml@1.0"))["packages"]["added"] == []


# -- the same version, another content --------------------------------------------------------------------------------


@pytest.mark.parametrize("make", [cdx, spdx])
def test_another_content_under_the_same_version(make: Any) -> None:
    r = ask(make(("pkg:npm/left@1.0.0", A)), make(("pkg:npm/left@1.0.0", B)))
    assert (r["verdict"], keys(r, "findings"), r["findings"][0]["severity"]) == ("at-risk", {"content"}, "high")
    assert "npm left 1.0.0 (SHA256 aaaaaaaaaaaa... and now bbbbbbbbbbbb...)" in r["findings"][0]["detail"]
    assert ask(make(("pkg:npm/left@1.0.0", A)), make(("pkg:npm/left@1.0.0", A.upper())))["verdict"] == "ok"


def test_a_digest_on_one_side_or_for_another_processor_says_nothing() -> None:
    r = ask(cdx(("pkg:npm/left@1.0.0", A)), cdx("pkg:npm/left@1.0.0"))
    assert r["verdict"] == "ok" and "0 package version(s) have a strong digest in both lists." in r["limits"]
    one, other = (("pkg:deb/debian/a@1?arch=amd64", A), ("pkg:deb/debian/a@1?arch=arm64", B))
    assert keys(ask(cdx(one), cdx(other)), "notDetermined") == {"digests-apart"}
    same = ("pkg:deb/debian/a@1?arch=x86_64", B)
    assert keys(ask(cdx(one), cdx(same)), "findings") == {"content"}, "amd64 and x86_64 are one"


def test_the_same_version_in_another_spelling_is_held_to_it() -> None:
    for a, b in (("pkg:npm/a@1.0.0", "pkg:npm/a@v1.0.0"), ("pkg:pypi/a@1.0", "pkg:pypi/a@1.0.0")):
        assert keys(ask(cdx((a, A)), cdx((b, B))), "findings") == {"content"}


def test_the_release_itself_with_another_content() -> None:
    def one(digest: str, version: str = "1.0") -> Obj:
        o = cdx("pkg:npm/a@1.0.0")
        o["metadata"]["component"] |= {"version": version, "hashes": [{"alg": "SHA-256", "content": digest}]}
        return o

    assert keys(ask(one(A), one(B)), "findings") == {"itself-content"}
    assert ask(one(A), one(B, "1.1"))["verdict"] == ask(one(A), one(A))["verdict"] == "ok"
    for word in ("latest", "main", "1.0-SNAPSHOT"):
        r = ask(one(A, word), one(B, word))
        assert r["verdict"] == "ok" and any("meant to move" in n for n in r["notes"])
    both = one(A)
    both["metadata"]["component"]["hashes"].append({"alg": "SHA-256", "content": B})
    assert keys(ask(one(A), both), "notDetermined") == {"itself-more"}


def test_a_swap_under_a_lost_package_url_or_another_processor() -> None:
    bare = cdx(("pkg:npm/left@1.0.0", B), "pkg:npm/a@1.0.0")
    del bare["components"][0]["purl"]
    assert "digests-apart" in keys(ask(cdx(("pkg:npm/left@1.0.0", A), "pkg:npm/a@1.0.0"), bare), "notDetermined")
    amd, arm, risc = (f"pkg:deb/debian/a@1?arch={x}" for x in ("amd64", "arm64", "riscv64"))
    assert "digests-apart" in keys(ask(cdx((amd, A), (arm, A)), cdx((amd, A), (risc, B))), "notDetermined")
    assert ask(cdx((amd, A), (arm, A)), cdx((amd, A)))["verdict"] == "ok"


def test_what_is_described_is_not_hidden() -> None:
    old, new = spdx("pkg:npm/a@1.0.0", "pkg:deb/debian/openssl@3"), spdx("pkg:npm/a@1.0.0", "pkg:deb/debian/openssl@1")
    old["documentDescribes"], new["documentDescribes"] = ["SPDXRef-0"], ["SPDXRef-1"]
    assert "described" in keys(ask(old, new), "notDetermined")


def test_versions_and_processors_are_shown_as_they_were_written() -> None:
    r = ask(cdx(("pkg:pypi/requests@2.32.0", A)), cdx(("pkg:pypi/requests@2.32.0", B)))
    assert "pypi requests 2.32.0 (" in r["findings"][0]["detail"]
    old = cdx("pkg:rpm/redhat/a@1-1?arch=x86_64", "pkg:rpm/redhat/a@1-1?arch=i686")
    new = cdx("pkg:rpm/redhat/a@2-1?arch=x86_64", "pkg:rpm/redhat/a@1-1?arch=i686")
    assert names(ask(old, new), "newer") == ["rpm a:x86_64 1-1>2-1"]


def test_the_digest_of_a_licence_is_not_that_of_the_package() -> None:
    def one(digest: str, kind: str) -> Obj:
        o = cdx("pkg:npm/a@1.0.0")
        held = [{"alg": "SHA-256", "content": digest}]
        o["components"][0]["externalReferences"] = [{"type": kind, "url": "https://x", "hashes": held}]
        return o

    for kind in ("license", "bom", "vcs", "attestation"):
        assert ask(one(A, kind), one(B, kind))["verdict"] == "ok"


def test_digests_in_the_places_and_spellings_tools_use() -> None:
    def one(digest: str, alg: str = "SHA-256") -> Obj:
        o = cdx("pkg:pypi/requests@2.32.0")
        held = [{"alg": alg, "content": digest}]
        o["components"][0]["externalReferences"] = [{"type": "distribution", "url": "https://x", "hashes": held}]
        return o

    assert keys(ask(one(A), one(B)), "findings") == {"content"}
    assert keys(ask(one("sha256:" + A), one("sha256:" + B)), "findings") == {"content"}
    assert keys(ask(one("1" * 96, "BLAKE2b-384"), one("2" * 96, "BLAKE2b-384")), "findings") == {"content"}


def test_another_content_beside_the_old_one() -> None:
    left = "pkg:npm/left@1.0.0"
    r = ask(cdx((left, A), (left, A)), cdx((left, A), (left, B)))
    assert (r["verdict"], keys(r, "notDetermined")) == ("not-determined", {"content-more"})
    assert ask(cdx((left, A), (left, B)), cdx((left, A)))["verdict"] == "ok"


def test_a_snapshot_is_meant_to_change() -> None:
    snapshot = "pkg:maven/g/a@1.0-SNAPSHOT"
    r = ask(cdx((snapshot, A)), cdx((snapshot, B)))
    assert r["verdict"] == "ok" and any("meant to move" in n for n in r["notes"])


def test_what_is_accepted_is_what_was_seen() -> None:
    def pair(*archs: str) -> tuple[Obj, Obj]:
        one = [(f"pkg:deb/debian/a@1?arch={x}", A) for x in ("amd64", "arm64")]
        two = [(u, B if u.endswith(archs) else A) for u, _ in one]
        return cdx(*one), cdx(*two)

    key = ask(*pair("amd64"))["findings"][0]["acceptAs"]
    assert ask(*pair("amd64"), accept=[key])["verdict"] == "ok"
    assert ask(*pair("amd64", "arm64"), accept=[key])["verdict"] == "at-risk"
    many = [f"pkg:deb/debian/p{n}@1" for n in range(9)]
    gone = [
        ask(cdx("pkg:npm/b@1.0.0", *many[:n]), cdx("pkg:npm/b@1.0.0"))["notDetermined"][0]["acceptAs"] for n in (1, 9)
    ]
    assert gone[0] != gone[1]
    nothing = ask(cdx("pkg:npm/b@1.0.0"), cdx())
    assert nothing["notDetermined"] == [] and nothing["verdict"] == "not-determined"


def test_digests_too_weak_to_tell_are_not_held() -> None:
    def weak(digest: str) -> Obj:
        o = cdx(("pkg:npm/left@1.0.0", digest))
        o["components"][0]["hashes"][0]["alg"] = "MD5"
        return o

    assert ask(weak("1" * 32), weak("2" * 32))["verdict"] == "ok"


# -- lists that are no answer -----------------------------------------------------------------------------------------


def test_a_kind_of_package_that_is_missing_is_not_called_removed_and_fine() -> None:
    old = cdx("pkg:deb/debian/a@1", "pkg:npm/b@1.0.0")
    r = ask(old, cdx("pkg:npm/b@1.0.0"))
    assert (r["verdict"], keys(r, "notDetermined")) == ("not-determined", {"gone:deb"})
    assert keys(
        ask(cdx(*[f"pkg:deb/debian/p{n}@1" for n in range(19)]), cdx("pkg:deb/debian/p1@1")), "notDetermined"
    ) == {"fewer:deb"}
    others = [f"pkg:deb/debian/q{n}@1" for n in range(60)]
    assert keys(ask(cdx(*[f"pkg:deb/debian/p{n}@1" for n in range(100)]), cdx(*others)), "notDetermined") == {
        "fewer:deb"
    }
    many = [f"pkg:npm/p{n}@1.0.0" for n in range(30)]
    assert keys(ask(cdx(*many), cdx(*many[:10])), "notDetermined") == {"fewer:npm"}
    assert ask(cdx(*many), cdx(*many[:20]))["verdict"] == "ok"


def test_an_empty_list_settles_nothing() -> None:
    for pair in ((cdx(), cdx("pkg:npm/b@1.0.0")), (cdx("pkg:npm/b@1.0.0"), cdx()), (cdx(), cdx())):
        assert ask(*pair)["verdict"] == "not-determined"


def test_a_list_its_author_calls_incomplete() -> None:
    part = cdx("pkg:npm/b@1.0.0", compositions=[{"aggregate": "incomplete"}])
    assert keys(ask(cdx("pkg:npm/b@1.0.0"), part), "notDetermined") == {"incomplete:new"}


def test_two_tools_and_two_images() -> None:
    one = cdx("pkg:npm/b@1.0.0")
    assert keys(ask(one, cdx("pkg:npm/b@1.0.0", tool="trivy")), "notDetermined") == {"tools"}
    assert keys(ask(one, spdx("pkg:npm/b@1.0.0")), "notDetermined") >= {"tools"}
    assert ask(spdx("pkg:npm/b@1.0.0"), spdx("pkg:npm/b@1.0.0", tool="syft-1.10.0"))["verdict"] == "ok"
    nameless = cdx("pkg:npm/b@1.0.0", tool=None)
    assert keys(ask(nameless, nameless), "notDetermined") == {"tools"}
    other = cdx("pkg:npm/b@1.0.0", image="registry.example.com/other:1")
    assert keys(ask(one, other), "notDetermined") == {"images"}
    assert ask(one, cdx("pkg:npm/b@1.0.0", image="registry.example.com/shop:2@sha256:" + A))["verdict"] == "ok"
    for a, b, same in (("shop-2.3", "shop-2.4", True), ("@acme/shop@1", "@acme/shop@2", True), ("localhost:5000/a:1",
                       "localhost:5000/a", True), ("@acme/shop", "@acme/other", False)):  # fmt: skip
        r = ask(cdx("pkg:npm/b@1.0.0", image=a), cdx("pkg:npm/b@1.0.0", image=b))
        assert (r["verdict"] == "ok") == same, (a, b)


def test_a_package_without_a_version() -> None:
    bare = cdx("pkg:npm/b")
    assert keys(ask(cdx("pkg:npm/b@1.0.0"), bare), "notDetermined") >= {"no-version:new"}


@pytest.mark.parametrize("spoiled", [
    {"components": [{"name": "x", "externalReferences": [{"type": ["distribution"], "hashes": []}], "type": [1]}]},
    {"components": 1}, {"components": [1, None, {"name": 1}, {"name": "x", "hashes": 1}, {"name": "x", "hashes": [1]}]},
    {"metadata": 1, "components": []}, {"metadata": {"tools": [1, {"name": None}]}},
])  # fmt: skip
def test_a_list_in_another_shape_breaks_nothing(spoiled: Obj) -> None:
    odd = {"bomFormat": "CycloneDX", "specVersion": "1.6", **spoiled}
    assert ask(odd, cdx("pkg:npm/b@1.0.0"))["verdict"] != "ok"
    flat = {"spdxVersion": "SPDX-2.3", "packages": [1, {"name": "x", "checksums": [1, {}], "externalRefs": 1}],
            "creationInfo": {"creators": 1}}  # fmt: skip
    ask(flat, flat)


# -- the order of versions --------------------------------------------------------------------------------------------


def test_pypi_versions_are_ordered_as_pep_440_does() -> None:
    version = pytest.importorskip("packaging.version").Version
    pick = random.Random(7)

    def make() -> str:
        v = pick.choice(["", "", "1!"]) + ".".join(
            str(pick.choice([0, 0, 1, 2, 10])) for _ in range(pick.randint(1, 4))
        )
        v += pick.choice(["", "", "a1", ".b2", "-rc.10", "_pre", "RC1"]) + pick.choice(["", "", ".post1", "-2", "-r3"])
        return v + pick.choice(["", "", ".dev0", "dev3"]) + pick.choice(["", "", "+1", "+abc", "+1.a", "+a.1"])

    for _ in range(4000):
        a, b = make(), make()
        x, y = version(a), version(b)
        assert a == b or sbom_diff.compare("pypi", a, b) == (x > y) - (x < y), (a, b)


def test_semver_puts_versions_in_the_order_its_own_text_gives() -> None:
    rising = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
              "1.0.0-rc.1", "1.0.0", "2.0.0", "2.1.0", "2.1.1"]  # fmt: skip
    for n, a in enumerate(rising):
        for m, b in enumerate(rising):
            assert sbom_diff.compare("npm", a, b) == (n > m) - (n < m)
    assert sbom_diff.compare("npm", "1.0.0+a", "1.0.0+b") is None
    assert sbom_diff.compare("npm", "latest", "1.0.0") is None


# -- the command ------------------------------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name, o in (("old", cdx("pkg:npm/b@1.1.0")), ("new", cdx("pkg:npm/b@1.0.0"))):
        (tmp_path / name).write_text(json.dumps(o))
    old, new = str(tmp_path / "old"), str(tmp_path / "new")
    assert main(["vuln", "sbom-diff", old, new]) == 1
    said = capsys.readouterr().out
    assert "< npm b 1.1.0 -> 1.0.0" in said and "went back to an older version" in said
    assert main(["vuln", "sbom-diff", new, old]) == 0
    capsys.readouterr()
    assert main(["--format", "json", "vuln", "sbom-diff", old, old]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "ok"
    (tmp_path / "x").write_text("{}")
    assert main(["vuln", "sbom-diff", old, str(tmp_path / "x")]) == 2
