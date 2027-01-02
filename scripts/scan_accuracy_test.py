"""How right `kube-noob vuln scan` is on real images, beside Trivy and Grype (G734).

Usage (in CI, with Docker and both scanners on the PATH):
    python scripts/scan_accuracy_test.py --db advisories.db -o results.json IMAGE...

Two scanners that agree can both be wrong, so agreement is counted and is no measure here. The measure is somebody else:

- **Packages of the system**: the package manager in the image lists them (dpkg-query, apk, rpm).
- **Holes in Debian and Alpine**: the distribution's own tracker says in which version each was fixed or that it is
  open, and the distribution's own program compares the versions (`dpkg --compare-versions`, `apk version -t`). For
  every installed package each record of the tracker is asked, so what no scanner found is counted as well.
- **Holes in Ubuntu**: its own page of each CVE says the same for each release. Only the CVEs that one of the scanners
  names are asked about, so what all three miss is not counted.
- **Holes in Go programs**: `govulncheck -mode=binary`, by the makers of Go, says which vulnerable functions a program
  holds. A module with a hole in a function that is not in the program is no hole in the program.
- **Holes in packages of a language**: OSV's own service is asked for the package and the version. Its data are the
  data `vuln scan` reads, so this tests the reading of versions and ranges and not the data.

Where there is no such judge (Red Hat, SUSE), only the differences are given, each with its reason.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from kube_noob.vuln import reports

Obj = dict[str, Any]
DOCKER = shutil.which("docker") or "docker"
GOVULNCHECK = shutil.which("govulncheck") or "govulncheck"
STRIP = shutil.which("strip") or "strip"
READELF = shutil.which("readelf") or "readelf"
CURL = shutil.which("curl") or "curl"
DPKG = shutil.which("dpkg") or "dpkg"
NOOB = (sys.executable, "-m", "kube_noob", "vuln")
DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
ALPINE = "https://secdb.alpinelinux.org/v{}/{}.json"
UBUNTU = "https://ubuntu.com/security/cves/{}.json"
OSV = "https://api.osv.dev/v1/querybatch"
OSV_ONE = "https://api.osv.dev/v1/vulns/{}"
LIST = {
    "deb": "dpkg-query -W -f '${db:Status-Status}|${Package}|${Version}|${source:Package}|${source:Version}\\n'",
    "apk": "apk list -I 2>/dev/null",
    "rpm": "rpm -qa --qf 'installed|%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}|%{SOURCERPM}|\\n'",
}
SYSTEM = {"deb": "deb", "apk": "apk", "apkg": "apk", "rpm": "rpm"}
LANGUAGES = {"npm": "npm", "pypi": "PyPI", "golang": "Go", "maven": "Maven", "gem": "RubyGems", "composer": "Packagist"}


def run(*args: str, ok: tuple[int, ...] = (0,), timeout: int = 900) -> str:
    done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if done.returncode not in ok:
        raise SystemExit(
            f"::error title=scan accuracy setup::{' '.join(args)[:160]}: {done.returncode} {done.stderr[-500:]}"
        )
    return done.stdout


def fetch(url: str, body: Obj | None = None) -> Any:
    """By curl, which follows the proxy and the certificates of the machine, and is asked for https and nothing else."""
    args = ["--proto", "=https", "-fsSL", "--retry", "5", "--retry-all-errors", "--max-time", "180", url]
    if body is not None:
        args += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    asked = json.dumps(body) if body is not None else None
    done = subprocess.run([CURL, *args], input=asked, capture_output=True, text=True, timeout=1200, check=False)
    if done.returncode:
        raise SystemExit(f"::error title=scan accuracy setup::{url} did not answer: {done.stderr[-300:]}")
    return json.loads(done.stdout)


def cves(f: reports.Finding) -> set[str]:
    return {x for x in (f.cve, f.vuln_id, *f.aliases) if x.startswith("CVE-")} or {f.vuln_id}


# -- what is in the image ---------------------------------------------------------------------------------------------


def installed(image: str) -> tuple[str, list[tuple[str, str, str, str]]]:
    """The system's packages as its own manager lists them: name, version, source, version of the source."""
    for kind, command in LIST.items():
        tool = command.split()[0]
        said = run(
            DOCKER, "run", "--rm", "--entrypoint", "sh", image, "-c", f"command -v {tool} && {command}", ok=(0, 1, 127)
        )
        lines = said.splitlines()[1:]
        if not lines:
            continue
        rows = []
        for line in lines:
            if kind == "apk":
                # musl-1.2.4-r2 x86_64 {musl} (MIT) [installed]
                if m := re.match(r"(\S+)-(\d\S*-r\d+) \S+ \{(\S+)\}", line):
                    rows.append((m[1], m[2], m[3], m[2]))
                continue
            state, name, version, source, source_version = line.split("|")
            if state == "installed" and name != "gpg-pubkey":
                rows.append((name, version.removeprefix("0:"), source or name, source_version or version))
        return kind, rows
    return "", []


def release(image: str) -> Obj:
    said = run(DOCKER, "run", "--rm", "--entrypoint", "sh", image, "-c", "cat /etc/os-release", ok=(0, 1, 127))
    return {k: v.strip('"') for k, _, v in (x.partition("=") for x in said.splitlines()) if k}


# -- the judges -------------------------------------------------------------------------------------------------------


@functools.cache
def debian() -> Obj:
    said: Obj = fetch(DEBIAN)
    return said


@functools.cache
def alpine(version: str) -> Obj:
    out: dict[str, Obj] = {}
    for part in ("main", "community"):
        for p in fetch(ALPINE.format(version, part))["packages"]:
            out.setdefault(p["pkg"]["name"], {}).update(p["pkg"].get("secfixes") or {})
    return out


@functools.cache
def dpkg_lt(a: str, b: str) -> bool:
    return subprocess.run([DPKG, "--compare-versions", a, "lt", b], check=False).returncode == 0


@functools.cache
def ubuntu(cve: str) -> Obj:
    """The page of one CVE, nothing for one that Ubuntu has none of. A busy site answers with a page that is no JSON."""
    args = ["--proto", "=https", "-sSL", "--retry", "5", "--max-time", "60", "-w", "\n%{http_code}"]
    last = ""
    for again in range(6):
        time.sleep(again * 10)
        body, _, code = run(CURL, *args, UBUNTU.format(cve)).rpartition("\n")
        if code.strip() == "404":
            return {}
        last = f"HTTP {code.strip()}, {body[:80]!r}"
        with contextlib.suppress(json.JSONDecodeError):
            if code.strip() == "200":
                said: Obj = json.loads(body)
                return said
    raise SystemExit(f"{UBUNTU.format(cve)}: {last}")


def asked_of_ubuntu(
    rows: list[tuple[str, str, str, str]], system: Obj, named: set[tuple[str, str]]
) -> dict[tuple[str, str], str]:
    """(package, CVE) -> what Ubuntu's page says of its source in this release, for what one of the scanners names."""
    made = {name: (source, version) for name, _, source, version in rows}
    out = {}
    ahead(ubuntu, (c for _, c in named if c.startswith("CVE-")), 8)
    for package, cve in sorted(named):
        source, version = made.get(package, ("", ""))
        pages = [p for p in ubuntu(cve).get("packages", []) if p.get("name") == source] if cve[:4] == "CVE-" else []
        said = [x for p in pages for x in p["statuses"] if x["release_codename"] == system.get("VERSION_CODENAME")]
        status, fixed = (said[0]["status"], str(said[0].get("description") or "")) if said else ("", "")
        if status == "released":
            out[package, cve] = "affected" if dpkg_lt(version, fixed) else "clean"
        elif status in ("needed", "pending", "in-progress", "deferred", "ignored"):
            out[package, cve] = "affected"
        else:
            out[package, cve] = "clean" if status in ("not-affected", "DNE") else "undetermined"
    return out


def apk_lt(image: str, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], bool]:
    """Every comparison of an image in one container: `apk version -t A B` prints <, = or >."""
    out: dict[tuple[str, str], bool] = {}
    for at in range(0, len(pairs), 400):
        part = pairs[at : at + 400]
        script = "; ".join(f"apk version -t '{a}' '{b}'" for a, b in part)
        said = run(DOCKER, "run", "--rm", "--entrypoint", "sh", image, "-c", script).split()
        if len(said) != len(part):
            raise SystemExit(f"::error title=scan accuracy setup::apk compared {len(said)} of {len(part)} versions")
        out |= {p: s == "<" for p, s in zip(part, said, strict=True)}
    return out


def truth(image: str, kind: str, rows: list[tuple[str, str, str, str]], system: Obj) -> dict[tuple[str, str], str]:
    """(package, CVE) -> affected, minor (Debian: open and of no importance) or clean, by the distribution. It speaks of
    sources, and each package is judged by the version of the source that it was made from."""
    out: dict[tuple[str, str], str] = {}
    made: dict[tuple[str, str], set[str]] = defaultdict(set)
    for name, _, source, version in rows:
        made[source, version].add(name)
    sources = set(made)
    if kind == "deb" and system.get("ID") == "debian":
        codename = system.get("VERSION_CODENAME", "")
        for source, version in sorted(sources):
            for cve, record in debian().get(source, {}).items():
                said = record.get("releases", {}).get(codename)
                if said is None or not cve.startswith("CVE-"):
                    continue
                fixed = said.get("fixed_version", "")
                if said["status"] == "resolved":
                    hit = fixed not in ("", "0") and dpkg_lt(version, fixed)
                    verdict = "affected" if hit else "clean"
                elif said["status"] == "open":
                    verdict = "minor" if said.get("urgency") == "unimportant" else "affected"
                else:
                    verdict = "undetermined"
                for name in made[source, version]:
                    if out.get((name, cve)) != "affected":
                        out[name, cve] = verdict
    if kind == "apk" and system.get("ID") == "alpine":
        fixes = alpine(".".join(system["VERSION_ID"].split(".")[:2]))
        asked = [(s, v, fix, c) for s, v in sorted(sources) for fix, c in fixes.get(s, {}).items()]
        older = apk_lt(image, sorted({(v, fix) for _, v, fix, _ in asked if fix != "0"}))
        for source, version, fix, named in asked:
            for cve in {c for x in named for c in re.findall(r"CVE-\d{4}-\d+", x)}:
                hit = fix != "0" and older[version, fix]
                for name in made[source, version]:
                    if out.get((name, cve)) != "affected":
                        out[name, cve] = "affected" if hit else "clean"
    return out


def osv(packages: set[tuple[str, str, str]]) -> dict[tuple[str, str, str], set[str]]:
    """What OSV's service says of each package: the ids, each with the CVEs it stands for."""
    out: dict[tuple[str, str, str], set[str]] = {}
    rows = sorted(packages)
    for at in range(0, len(rows), 500):
        part = rows[at : at + 500]
        asked = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]
        for row, said in zip(part, fetch(OSV, {"queries": asked})["results"], strict=True):
            out[row] = {v["id"] for v in said.get("vulns") or []}
    return out


def ahead(ask: Callable[[str], Any], names: Iterable[str], at_once: int = 12) -> None:
    """Ask for many pages at once. Each is kept, and read where it is needed."""
    with ThreadPoolExecutor(at_once) as pool:
        list(pool.map(ask, sorted(set(names))))


@functools.cache
def one(ident: str) -> Obj:
    said: Obj = fetch(OSV_ONE.format(ident))
    return said


def ids_of(report: reports.ScanReport, path: str) -> set[str]:
    """Every id of the holes that a scanner names in one Go program."""
    mine = (f for f in report.findings if f.package.ecosystem == "golang" and path in f.paths)
    return {i for f in mine for i in (f.cve, f.vuln_id, *f.aliases)}


def without_symbols(held: Path, path: str, db: str, folder: Path) -> set[str]:
    """What `vuln scan` says of the same program when its table of symbols is gone, as it is from most that are shipped.

    govulncheck sees no function in such a program and calls every one of them vulnerable, so it cannot judge it.
    """
    (folder / "stripped").mkdir(exist_ok=True)
    run(STRIP, "-o", str(folder / "stripped/program"), str(held))
    (folder / "stripped/Dockerfile").write_text(f"FROM scratch\nCOPY program {path}\n")
    run(DOCKER, "build", "-q", "-t", "scan-accuracy/stripped:1", str(folder / "stripped"))
    run(DOCKER, "save", "-o", str(folder / "stripped.tar"), "scan-accuracy/stripped:1")
    told = folder / "stripped.json"
    how = ("--platform", "linux/amd64", "--fail-on", "never")
    run(*NOOB, "scan", str(folder / "stripped.tar"), "--db", db, "-o", str(told), *how, ok=(0, 1, 5))
    run(DOCKER, "rmi", "scan-accuracy/stripped:1")
    return ids_of(reports.parse(told.read_bytes(), "stripped", 400), path)


def go_programs(image: str, parsed: dict[str, reports.ScanReport], folder: Path, db: str) -> Obj:
    """Each Go program held to govulncheck: the ids whose functions it found in the program, and what each scanner says
    of the same program."""
    out: Obj = {}
    found = [f for f in parsed["kube-noob"].findings if f.package.ecosystem == "golang"]
    for path in sorted({p for f in found for p in f.paths})[:6]:
        box = run(DOCKER, "create", image, "none").strip()
        held = folder / "program"
        run(DOCKER, "cp", "-L", f"{box}:{path}", str(held))
        run(DOCKER, "rm", box)
        if ".symtab" not in run(READELF, "-SW", str(held)):
            out[path] = {"notJudged": "it was shipped without its table of symbols, which govulncheck needs"}
            continue
        said = run(GOVULNCHECK, "-mode=binary", "-format=json", str(held), ok=(0, 3))
        called, other, at = set(), set(), 0
        reader = json.JSONDecoder()
        while at < len(said):
            doc, at = reader.raw_decode(said, at)
            at += len(said[at:]) - len(said[at:].lstrip())
            if hit := doc.get("finding"):
                (called if hit["trace"][0].get("function") else other).add(hit["osv"])
        ahead(one, called | other)
        names = {i: {i, *one(i).get("aliases", [])} for i in called | other}
        row: Obj = {"called": len(called), "onlyInTheModule": len(other - called)}
        for name, x in parsed.items():
            has = ids_of(x, path)
            besides = sorted(i for i in other - called if names[i] & has)
            row[name] = {
                "found": sum(bool(names[i] & has) for i in called),
                "missed": sorted(i for i in called if not names[i] & has)[:40],
                "nNotInTheProgram": len(besides),
                "notInTheProgram": besides[:40],
            }
        ours, bare = ids_of(parsed["kube-noob"], path), without_symbols(held, path, db, folder)
        row["withoutSymbols"] = {
            "same": ours == bare,
            "more": sorted(bare - ours)[:40],
            "less": sorted(ours - bare)[:40],
        }
        out[path] = row
    return out


# -- one image --------------------------------------------------------------------------------------------------------


def score(found: set[Any], right: dict[Any, str]) -> Obj:
    """What is affected and found, missed, and found though the judge says it is clean."""
    affected = {k for k, v in right.items() if v == "affected"}
    wrong = {k for k in found if right.get(k) == "clean"}
    return {
        "affected": len(affected),
        "found": len(affected & found),
        "missed": sorted(" ".join(k) for k in affected - found)[:60],
        "wrong": sorted(" ".join(k) for k in wrong)[:60],
        "nWrong": len(wrong),
        "minorFound": sum(1 for k in found if right.get(k) == "minor"),
        "notJudged": sum(1 for k in found if right.get(k, "undetermined") == "undetermined"),
    }


def scans(image: str, db: str, folder: Path) -> dict[str, Path]:
    out = {n: folder / f"{n}.json" for n in ("kube-noob", "trivy", "grype")}
    tar = folder / "image.tar"
    run(DOCKER, "save", "-o", str(tar), image)
    began = time.monotonic()
    how = ("--name", image, "--platform", "linux/amd64", "--fail-on", "never", "--format", "json")
    said = run(*NOOB, "scan", str(tar), "--db", db, "-o", str(out["kube-noob"]), *how, ok=(0, 1, 5))
    (folder / "said.json").write_text(said)
    print(f"  scanned in {time.monotonic() - began:.1f} s")
    tar.unlink()
    run(
        "trivy",
        "image",
        "--quiet",
        "--scanners",
        "vuln",
        "-f",
        "json",
        "--list-all-pkgs",
        "-o",
        str(out["trivy"]),
        image,
    )
    out["grype"].write_text(run("grype", "--quiet", "--by-cve", "-o", "json", image))
    return out


def look(image: str, db: str) -> Obj:
    run(DOCKER, "pull", "--quiet", "--platform", "linux/amd64", image)
    digest = json.loads(run(DOCKER, "image", "inspect", image))[0]["RepoDigests"][0]
    kind, rows = installed(image)
    system = release(image)
    with tempfile.TemporaryDirectory() as tmp:
        files = scans(image, db, Path(tmp))
        parsed = {n: reports.parse(p.read_bytes(), n, 400) for n, p in files.items()}
        sizes = {n: p.stat().st_size for n, p in files.items()}
        said = json.loads((Path(tmp) / "said.json").read_text())["images"][0]
        beside = {}
        for other in ("trivy", "grype"):
            both = ("-r", str(files["kube-noob"]), "-r", str(files[other]))
            got = run(*NOOB, "compare", "--same-image", *both, "--format", "json", ok=(0, 1, 5))
            beside[other] = json.loads(got)
        programs = go_programs(image, parsed, Path(tmp), db)
    of_source: dict[str, set[str]] = defaultdict(set)
    for name, _, src, _ in rows:
        of_source[src].add(name)
    there = {name for name, *_ in rows}
    named = {
        name: {
            (p, c)
            for f in r.findings
            if SYSTEM.get(f.package.ecosystem) == kind
            # One that tells of the source tells of every package that is made from it.
            for p in ([f.package.name] if f.package.name in there else of_source.get(f.package.name, [f.package.name]))
            for c in cves(f)
        }
        for name, r in parsed.items()
    }
    if system.get("ID") == "ubuntu":
        right = asked_of_ubuntu(rows, system, set().union(*named.values()))
    else:
        right = truth(image, kind, rows, system)
    of_kernel = {name for name, _, src, _ in rows if src.startswith("linux")}
    out: Obj = {
        "image": digest, "asked": image, "system": system.get("PRETTY_NAME", ""), "kind": kind,
        "notDetermined": said["notDetermined"], "bytes": sizes, "scanners": {}, "packages": {}, "beside": {},
    }  # fmt: skip
    want = {(n, v) for n, v, _, _ in rows}
    for name, r in parsed.items():
        if r.packages and want and name != "grype":  # which lists only what it found something in
            has = {(p.name, p.version) for p in r.packages if SYSTEM.get(p.ecosystem) == kind}
            out["packages"][name] = {
                "listed": len(want), "missing": sorted(" ".join(x) for x in want - has)[:20],
                "extra": sorted(" ".join(x) for x in has - want)[:20],
            }  # fmt: skip
        if right:
            # An image has at most the headers of a kernel: Grype leaves them out, and `vuln scan` sets them apart.
            core = {k for k in named[name] if k[0] in of_kernel}
            rest = {k: v for k, v in right.items() if k[0] not in of_kernel}
            out["scanners"][name] = score(named[name] - core, rest)
            kernel = score(core, {k: v for k, v in right.items() if k[0] in of_kernel})
            out["scanners"][name]["kernelHeaders"] = {k: kernel[k] for k in ("affected", "found", "nWrong")}
    # What Trivy lists and `vuln scan` does not is asked about as well, so a library that it does not know is a miss.
    listed = {
        n: {(LANGUAGES[p.ecosystem], p.name, p.version) for p in r.packages if p.ecosystem in LANGUAGES and p.version}
        for n, r in parsed.items()
        if n != "grype"
    }
    out["languages"] = languages(listed["kube-noob"] | listed["trivy"], parsed)
    for eco, row in out["languages"].items():
        ours, theirs = ({x[1:] for x in listed[n] if x[0] == eco} for n in ("kube-noob", "trivy"))
        row["listed"] = {
            "both": len(ours & theirs),
            "kube-noob": sorted(" ".join(x) for x in ours - theirs)[:60],
            "trivy": sorted(" ".join(x) for x in theirs - ours)[:60],
        }
    out["goPrograms"] = programs
    for other, d in beside.items():
        why: dict[str, dict[str, Any]] = {}
        for side, held in d["only"].items():
            by: dict[str, list[str]] = defaultdict(list)
            for row in held:
                by[row["reason"]] += [f"{row['ecosystem']}/{row['package']} {row['version']} {i}" for i in row["ids"]]
            why[side.removesuffix(".json")] = {k: {"n": len(v), "such as": v[:25]} for k, v in by.items()}
        out["beside"][other] = {"both": d["both"], "only": why}
    return out


def languages(packages: set[tuple[str, str, str]], parsed: dict[str, reports.ScanReport]) -> Obj:
    """Against OSV's service, by the ids it gives. A hole that `vuln scan` leaves out because the Go program does not
    hold the package is told apart by nobody here, so Go has a count of its own."""
    asked = osv(packages) if packages else {}
    out: Obj = {}
    for eco in sorted({e for e, _, _ in packages}):
        right = {(f"{n}@{v}", i) for (e, n, v), ids in asked.items() if e == eco for i in ids}
        row: Obj = {"packages": sum(e == eco for e, _, _ in packages), "advisories": len(right)}
        ahead(one, (i for _, i in right))
        # One hole has several ids (GHSA, CVE, GO, PYSEC): any of them names it.
        names = {(p, i): {i, *one(i).get("aliases", [])} for p, i in right if not one(i).get("withdrawn")}
        for name, r in parsed.items():
            # Grype names a library by its artifact, without the group.
            has: dict[str, set[str]] = defaultdict(set)
            for f in r.findings:
                if LANGUAGES.get(f.package.ecosystem) == eco:
                    has[f"{f.package.name}@{f.package.version}".rpartition(":")[2]] |= {f.cve, f.vuln_id, *f.aliases}
            found = {k for k, ids in names.items() if ids & has[k[0].rpartition(":")[2]]}
            known = defaultdict(set)
            for (p, _), ids in names.items():
                known[p.rpartition(":")[2]] |= ids
            extra = {f"{p} {min(ids)}" for p, ids in has.items() for _ in [0] if not ids <= known[p] and ids - known[p]}
            row[name] = {
                "found": len(found), "of": len(names), "missed": sorted(" ".join(k) for k in set(names) - found)[:40],
                "more": len(extra),
            }  # fmt: skip
        out[eco] = row
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", required=True)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("images", nargs="+")
    a = p.parse_args()
    out, failed = [], []
    for image in a.images:
        print(f"== {image}", flush=True)
        try:
            row = look(image, a.db)
        except (
            SystemExit,
            OSError,
            ValueError,
            KeyError,
            subprocess.SubprocessError,
        ) as exc:  # one image that cannot be measured is told, and the others are not lost
            print(f"::error title=scan accuracy::{image}: {type(exc).__name__}: {str(exc)[:400]}", flush=True)
            failed.append(image)
            continue
        out.append(row)
        print(json.dumps(row, indent=1), flush=True)
        run(DOCKER, "image", "rm", "-f", image, ok=(0, 1))
    Path(a.output).write_text(json.dumps(out, indent=1) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
