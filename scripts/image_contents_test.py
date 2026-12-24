"""What `kube-noob build contents` says of real images, against those images (G620).

Usage (in CI, with Docker): python scripts/image_contents_test.py IMAGE...

Each image is saved to disk and read there. Then a container of it answers for itself: how many packages its own package
manager lists, and which setuid and setgid programs `find` sees. The two must agree. From each image it then builds one
whose package records are removed by a later layer, and one with a setuid program nobody packaged, and the report must
find exactly that. The results are GitHub annotations.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from kube_noob.build import contents, oci

DOCKER = shutil.which("docker") or "docker"
COUNT = {
    "dpkg": "dpkg-query -W -f '${db:Status-Status}\\n' | grep -c '^installed$'",
    "apk": "apk info 2>/dev/null | wc -l",
}
RAISED = "find / -xdev \\( -path /proc -o -path /sys \\) -prune -o -type f \\( -perm -4000 -o -perm -2000 \\) -print"
RECORDS = "/var/lib/dpkg /lib/apk/db /usr/lib/apk/db /var/lib/rpm /usr/lib/sysimage/rpm"


def docker(*args: str, stdin: str | None = None) -> str:
    done = subprocess.run([DOCKER, *args], input=stdin, capture_output=True, text=True, timeout=600, check=False)
    if done.returncode:
        raise SystemExit(f"::error title=build contents setup::docker {' '.join(args)[:200]}: {done.stderr[-600:]}")
    return done.stdout


def read(image: str, folder: Path) -> tuple[dict[str, Any], oci.ImageFiles]:
    layout = Path(tempfile.mkdtemp(dir=folder))
    with (
        subprocess.Popen([DOCKER, "save", image], stdout=subprocess.PIPE) as saved,
        tarfile.open(fileobj=saved.stdout, mode="r|") as tar,
    ):
        tar.extractall(layout, filter="data")
    if saved.returncode:
        raise SystemExit(f"::error title=build contents setup::docker save {image} failed")
    return contents.report(layout), oci.filesystems(layout, keep=contents._wanted)[0]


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
            report, fs = read(image, folder)
            one = report["images"][0]
            packages = one["packages"]
            expect(image, "read in full", fs.complete, f"{one['system']}, {packages}, not read: {fs.not_read}")
            if packages["records"] in COUNT:
                real = int(docker("run", "--rm", "--entrypoint", "sh", image, "-c", COUNT[packages["records"]]))
                expect(image, "packages", packages["count"] == real, f"read {packages['count']}, it lists {real}")
            raised = {f"/{p}" for p, runs in fs.files.items() if runs and fs.meta[p][0] & 0o6000}
            if [d for d in ("bin", "usr/bin") if fs.has_file(f"{d}/find")]:
                seen = set(docker("run", "--rm", "-u", "0", "--entrypoint", "sh", image, "-c", RAISED).split())
                expect(image, "setuid", raised == seen, f"read {sorted(raised)}, it has {sorted(seen)}")
            found = [f["acceptAs"] for f in one["findings"]]
            strays = [k for k in found if k != "support-ended"]
            expect(image, "nothing made up", not strays, f"findings {found}; not determined {one['notDetermined']}")

            stripped = f"kn-contents-stripped-{n}"
            docker("build", "-q", "-t", stripped, "-", stdin=f"FROM {image}\nUSER 0\nRUN rm -rf {RECORDS}\n")
            found = [f["acceptAs"] for f in read(stripped, folder)[0]["images"][0]["findings"]]
            expect(image, "records removed", "no-records" in found, f"findings {found}")

            added = f"kn-contents-setuid-{n}"
            steps = f"FROM {image}\nUSER 0\nRUN cp /bin/cat /usr/local/bin/up && chmod 4755 /usr/local/bin/up\n"
            docker("build", "-q", "-t", added, "-", stdin=steps)
            one = read(added, folder)[0]["images"][0]
            key = "raised:/usr/local/bin/up"
            named = key in [f["acceptAs"] for f in one["findings"]]
            told = "/usr/local/bin/up" in " ".join(one["notes"])
            wanted = named if packages["records"] in COUNT else told and not named
            expect(
                image, "setuid added", wanted, f"{key} is {'a finding' if named else 'a note' if told else 'missing'}"
            )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
