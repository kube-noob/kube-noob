"""`kube-noob vuln sbom-diff` (G667): what a new release brings, from two SBOMs."""

from __future__ import annotations

import json
import random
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
    assert r["verdict"] == "ok" and "0 package version(s) have a digest in both lists." in r["limits"]
    one, other = (("pkg:deb/debian/a@1?arch=amd64", A), ("pkg:deb/debian/a@1?arch=arm64", B))
    assert ask(cdx(one), cdx(other))["verdict"] == "ok"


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
    other = cdx("pkg:npm/b@1.0.0", image="registry.example.com/other:1")
    assert keys(ask(one, other), "notDetermined") == {"images"}
    assert ask(one, cdx("pkg:npm/b@1.0.0", image="registry.example.com/shop:2@sha256:" + A))["verdict"] == "ok"


def test_a_package_without_a_version() -> None:
    bare = cdx("pkg:npm/b")
    assert keys(ask(cdx("pkg:npm/b@1.0.0"), bare), "notDetermined") >= {"no-version:new"}


@pytest.mark.parametrize("spoiled", [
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
    assert sbom_diff.compare("npm", "1.0.0+a", "1.0.0+b") == 0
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
