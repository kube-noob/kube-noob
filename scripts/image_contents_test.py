"""What `kube-noob build contents` says of real images, against those images (G620).

Usage (in CI, with Docker): python scripts/image_contents_test.py IMAGE...

Each image is saved to disk and read there. Then it answers for itself: how many packages its own package manager lists,
and which setuid and setgid programs are in the filesystem Docker makes of it (`docker export`). The two must agree, and
nothing may be found in an image as its distribution ships it. From each image with a shell it then builds one whose
package records a later layer removes, one with a setuid program nobody packaged, and one with a repository that a later
layer deletes: the command must exit 1 and name exactly that. The results are GitHub annotations.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from kube_noob.build import baked, contents, oci
from kube_noob.build.filecaps import RECORD
from kube_noob.cli import main as kube_noob

DOCKER = shutil.which("docker") or "docker"
COUNT = {
    "dpkg": "dpkg-query -W -f '${db:Status-Status}\\n' | grep -c '^installed$'",
    "apk": "apk info 2>/dev/null | wc -l",
    "rpm": "rpm -qa | wc -l",
}
RECORDS = "/var/lib/dpkg /lib/apk/db /usr/lib/apk/db /var/lib/rpm /usr/lib/sysimage/rpm"
UP = "/usr/local/bin/up"


def docker(*args: str, stdin: str | None = None, check: bool = True) -> str:
    done = subprocess.run([DOCKER, *args], input=stdin, capture_output=True, text=True, timeout=600, check=False)
    if done.returncode and check:
        raise SystemExit(f"::error title=build contents setup::docker {' '.join(args)[:200]}: {done.stderr[-600:]}")
    return done.stdout if not done.returncode else ""


def save(image: str, folder: Path) -> Path:
    layout = Path(tempfile.mkdtemp(dir=folder))
    with (
        subprocess.Popen([DOCKER, "save", image], stdout=subprocess.PIPE) as saved,
        tarfile.open(fileobj=saved.stdout, mode="r|") as tar,
    ):
        tar.extractall(layout, filter="data")
    if saved.returncode:
        raise SystemExit(f"::error title=build contents setup::docker save {image} failed")
    return layout


def ask(layout: Path) -> tuple[int, dict[str, Any]]:
    """The command as a user runs it."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        code = kube_noob(["--format", "json", "build", "contents", "--image-layout", str(layout)])
    return code, json.loads(said.getvalue())


def raised(image: str) -> tuple[set[str], set[str]]:
    """The setuid and setgid programs of the filesystem Docker makes of the image, and its files with capabilities."""
    box = docker("create", image, "none").strip()
    with (
        subprocess.Popen([DOCKER, "export", box], stdout=subprocess.PIPE) as sent,
        tarfile.open(fileobj=sent.stdout, mode="r|") as tar,
    ):
        files = [m for m in tar if m.isfile() or m.islnk()]
    docker("rm", box)
    up = {"/" + m.name.lstrip("./") for m in files if m.mode & 0o6000 and m.mode & 0o111}
    return up, {"/" + m.name.lstrip("./") for m in files if RECORD in m.pax_headers}


def main(images: list[str]) -> int:
    bad = 0

    def expect(image: str, title: str, ok: bool, detail: str) -> None:
        nonlocal bad
        bad += not ok
        said = f"{'ok' if ok else 'FAIL'} {image}: {detail}"
        print(f"::{'notice' if ok else 'error'} title=build contents {title}::{said[:900]}")

    with tempfile.TemporaryDirectory() as held:
        folder = Path(held)
        for n, image in enumerate(images):
            layout = save(image, folder)
            code, report = ask(layout)
            one, fs = report["images"][0], next(oci.each(layout, contents._wanted, trace=baked.followed))
            packages = one["packages"]
            shown = f"exit {code}, {one['system']}, {packages}, findings {[f['acceptAs'] for f in one['findings']]}"
            open_ = [u["what"] for u in one["notDetermined"]]
            expect(image, "as shipped", code == 0, f"{shown}, not determined {open_}, not read {fs.not_read}")
            read = {f"/{p}" for p, runs in fs.files.items() if runs and fs.meta[p][0] & 0o6000}
            real, capable = raised(image)
            expect(image, "setuid", read == real, f"read {sorted(read)}, it has {sorted(real)}")
            carried = {f"/{p}" for p in fs.caps if p in fs.files}
            expect(image, "capabilities", carried == capable, f"read {sorted(carried)}, it has {sorted(capable)}")
            if not fs.has_shell:
                expect(image, "packages", bool(packages["count"]), f"read {packages['count']}; it has no shell to ask")
                continue
            listed = int(docker("run", "--rm", "--entrypoint", "sh", image, "-c", COUNT[packages["records"]]) or -1)
            expect(image, "packages", packages["count"] == listed, f"read {packages['count']}, it lists {listed}")

            for title, step, wanted in (
                ("records removed", f"rm -rf {RECORDS}", "no-records"),
                ("setuid added", f"cp /bin/cat {UP} && chmod 4755 {UP}", f"raised:{UP}"),
                (
                    "history left behind",
                    "mkdir -p /app/.git/objects/ab && echo x > /app/.git/objects/ab/c\nRUN rm -rf /app",
                    "git:/app/.git",
                ),
            ):
                name = f"kn-contents-{n}-{wanted.partition(':')[0]}"
                docker("build", "-q", "-t", name, "-", stdin=f"FROM {image}\nUSER 0\nRUN {step}\n")
                code, report = ask(save(name, folder))
                found = [f["acceptAs"] for f in report["images"][0]["findings"]]
                right = code == 1 and len(found) == 1 and found[0].startswith(wanted)
                expect(image, title, right, f"exit {code}, findings {found}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
