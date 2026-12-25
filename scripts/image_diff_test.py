"""Hold `kube-noob build diff` and the package list of `build contents` to real images (G657).

Usage (in CI, with docker and skopeo): python scripts/image_diff_test.py

The packages it reads are held to what dpkg, apk and rpm say inside each image, which of two versions is newer to what
dpkg and apk say, and what it finds in an image that was built here to what the build did.
"""

from __future__ import annotations

import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from kube_noob.build import contents, diff, inventory, oci
from kube_noob.vuln import rpmver

MIRROR = "public.ecr.aws/docker/library"
#: Two versions of each image, the older first
PAIRS = {
    "dpkg": (f"{MIRROR}/debian:12.5-slim", f"{MIRROR}/debian:12.11-slim"),
    "dpkg, larger": (f"{MIRROR}/python:3.12.2-slim-bookworm", f"{MIRROR}/python:3.12.10-slim-bookworm"),
    "apk": (f"{MIRROR}/alpine:3.20.0", f"{MIRROR}/alpine:3.20.6"),
    "rpm": ("registry.access.redhat.com/ubi9/ubi-minimal:9.4", "registry.access.redhat.com/ubi9/ubi-minimal:9.6"),
}
ASK = {
    "dpkg": ["dpkg-query", "-W", "-f", "${Package} ${Version} ${Architecture} ${db:Status-Status}\\n"],
    "apk": ["sh", "-c", "echo; echo; apk info -v | sort"],
    "rpm": ["rpm", "-qa", "--qf", "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\\n"],
}
BAD: list[str] = []


def run(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run([shutil.which(args[0]) or args[0], *args[1:]], input=stdin, capture_output=True, text=True,
                          timeout=600, check=False)  # fmt: skip
    if check and done.returncode:
        raise SystemExit(f"::error title=image diff setup::{' '.join(args)[:200]}: {done.stderr[-800:]}")
    return done.stdout


def expect(title: str, ok: bool, detail: object) -> None:
    if not ok:
        BAD.append(title)
    print(f"::{'notice' if ok else 'error'} title=image diff {title}::{'ok' if ok else 'FAIL'} {str(detail)[:900]}")


def layout(image: str, at: Path) -> Path:
    at.parent.mkdir(parents=True, exist_ok=True)
    run("docker", "pull", "-q", image)
    run("skopeo", "copy", f"docker-daemon:{image}", f"oci:{at}")
    return at


def told(kind: str, image: str) -> set[str]:
    """The packages by the image's own package manager, as `name version`, for rpm with the epoch."""
    out = run("docker", "run", "--rm", "--network", "none", "--entrypoint", ASK[kind][0], image, *ASK[kind][1:])
    if kind == "apk":
        return {line for line in out.rpartition("\n\n")[2].splitlines() if line}
    rows = [line.split() for line in out.splitlines()]
    if kind == "dpkg":
        return {" ".join(r[:3]) for r in rows if r[-1] == "installed"}
    return {" ".join(r[:3]) for r in rows if r[0] != "gpg-pubkey"}


def said(kind: str, at: Path) -> tuple[set[str], inventory.Inventory]:
    held = inventory.read(next(oci.each(at, contents._wanted)))
    if held is None:
        raise SystemExit(f"::error title=image diff setup::no records read in {at}")
    if kind == "apk":
        return {f"{p.name}-{p.version}" for p in held.packages}, held
    if kind == "rpm":
        return {f"{p.name} {p.version if ':' in p.version else f'0:{p.version}'} {p.arch}" for p in held.packages}, held
    return {f"{p.name} {p.version} {p.arch}" for p in held.packages}, held


def newer(kind: str, versions: set[str]) -> None:
    """Pairs of versions, held to the package manager's own order."""
    dice = random.Random(657)  # noqa: S311
    held = sorted(versions)
    pairs = [(dice.choice(held), dice.choice(held)) for _ in range(400)]
    # and each beside one that is longer, and one that is shorter by a digit
    pairs += [(v, w) for v in held[:80] for w in (f"{v}1", v[:-1]) if w[-2:].isalnum() and w[-1].isdigit()]
    apart: list[Any] = []
    if kind == "dpkg":
        signs = {-1: "lt", 0: "eq", 1: "gt"}
        for a, b in pairs:
            got = inventory.compare(kind, a, b)
            asks = ["dpkg", "--compare-versions", a, signs[got or 0], b]
            if got is None or subprocess.run(asks,
                                             capture_output=True, check=False).returncode:  # fmt: skip
                apart.append((a, b, got))
    elif kind == "rpm":  # its own order is of a version or a release alone
        halves = [(x, y) for a, b in pairs for x, y in zip(a.rpartition("-")[::2], b.rpartition("-")[::2], strict=True)
                  if x and y and ":" not in x + y]  # fmt: skip
        script = "".join(f"print(rpm.vercmp('{a}', '{b}') .. ' ')\n" for a, b in halves)
        out = run("docker", "run", "--rm", "-i", "--entrypoint", "sh", PAIRS["rpm"][1], "-c",
                  'rpm --eval "%{lua: $(cat)}"', stdin=script).split()  # fmt: skip
        apart = [(a, b, sign) for (a, b), sign in zip(halves, out, strict=True) if rpmver.rpmvercmp(a, b) != int(sign)]
    else:
        # What apk calls invalid it still orders, and here it has no order.
        checks = "".join(f"apk version -qc '{a}' '{b}' && echo ok || echo no\n" for a, b in pairs)
        valid = run("docker", "run", "--rm", "-i", PAIRS["apk"][1], "sh", stdin=checks).split("\n")
        good = [x for x, line in zip(pairs, (v for v in valid if v in ("ok", "no")), strict=True) if line == "ok"]
        unread = [x for x in good if inventory.compare(kind, *x) is None]
        expect(
            "apk versions that are read", len(good) > 300 and not unread, f"{len(good)} of {len(pairs)}: {unread[:5]}"
        )
        script = "".join(f"apk version -t '{a}' '{b}'\n" for a, b in pairs)
        out = run("docker", "run", "--rm", "-i", PAIRS["apk"][1], "sh", stdin=script).split()
        for (a, b), sign in zip(pairs, out, strict=True):
            got = inventory.compare(kind, a, b)
            if {"<": -1, "=": 0, ">": 1}[sign] != got and got is not None:
                apart.append((a, b, got, sign))
    expect(f"which of two {kind} versions is newer", not apart, f"{len(pairs)} pairs, {len(apart)} apart: {apart[:5]}")


def built(root: Path) -> None:
    """An image built here, whose changes are known."""
    base = PAIRS["dpkg"][1]
    (root / "change.sh").write_text(
        "set -e\nprintf x >> /usr/bin/tac\nprintf '#!/bin/sh\\n' > /usr/local/bin/agent\n"
        "chmod 4755 /usr/local/bin/agent\n"
        # a package goes back to an older version, by its record
        "awk '/^Package: tzdata$/ {f=1} f && /^Version:/ {$2=\"0.1\"; f=0} {print}' /var/lib/dpkg/status > /tmp/s\n"
        "cat /tmp/s > /var/lib/dpkg/status\nrm /tmp/s\n"
    )
    (root / "Dockerfile").write_text(
        f"FROM {base} AS v1\nRUN useradd -u 1000 app\nUSER app\nFROM v1 AS v2\nUSER root\n"
        "COPY change.sh /opt/change.sh\nRUN sh /opt/change.sh\nEXPOSE 2222\n"
    )
    for name in ("v1", "v2"):
        run("docker", "build", "-q", "--target", name, "-t", f"kn:{name}", str(root))
        run("skopeo", "copy", f"docker-daemon:kn:{name}", f"oci:{root / name}")
    r = diff.report(root / "v1", root / "v2", layout(base, root / "base"))
    held = r["images"][0]
    found = {f["acceptAs"].partition("@")[0]: f for f in held["findings"]}
    want = {"changed", "program", "raised:/usr/local/bin/agent", "user:root", "port"}
    print(diff.text(r))
    expect("an image built here", set(found) == want | {"older"} and "/usr/bin/tac" in found["changed"]["detail"],
           sorted(found))  # fmt: skip
    expect("what is above the base", held["builtOnBase"] and {f.get("from") for k, f in found.items() if k in (
        "changed", "program", "raised:/usr/local/bin/agent")} == {"app"}, held["builtOnBase"])  # fmt: skip
    r = diff.report(root / "v1", root / "v1")
    expect("the same image twice", r["verdict"] == "ok", r["verdict"])


def main() -> None:
    versions: dict[str, set[str]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, (old, new) in PAIRS.items():
            kind = name.partition(",")[0]
            at: dict[str, Any] = {}
            for which, image in (("old", old), ("new", new)):
                at[which] = layout(image, root / name.replace(", ", "-") / which)
                want, (got, held) = told(kind, image), said(kind, at[which])
                versions.setdefault(kind, set()).update(p.version for p in held.packages)
                expect(f"the packages of {image}", want == got, f"{len(got)}; apart: {sorted(want ^ got)[:6]}")
            r = diff.report(at["old"], at["new"])
            held_ = r["images"][0]["packages"]
            print(diff.text(r))
            expect(f"{name}, an update", not held_["older"] and not held_["changed"] and bool(held_["newer"]),
                   {k: len(v) for k, v in held_.items() if isinstance(v, list)})  # fmt: skip
            back = diff.report(at["new"], at["old"])["images"][0]["packages"]
            expect(f"{name}, the other way round", len(back["older"]) == len(held_["newer"]) and not back["newer"],
                   len(back["older"]))  # fmt: skip
            files = [f for f in r["images"][0]["findings"] if f["acceptAs"].startswith("changed@")]
            expect(f"{name}, no file of a package differs under the same version", not files, files[:1])
        newer("dpkg", versions["dpkg"])
        newer("apk", versions["apk"])
        newer("rpm", versions["rpm"])
        built(root)


if __name__ == "__main__":
    main()
    sys.exit(1 if BAD else 0)
