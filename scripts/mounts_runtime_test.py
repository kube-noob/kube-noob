#!/usr/bin/env python3
"""Hold what `kube-noob build fits` says of mounts to the runtimes themselves (G668).

It makes small images full of links, files and folders at random, and pods that mount volumes into them. Each is asked
about and then started with runc and with crun, with the mounts in the order containerd gives them. Where the command
says that nothing starts, neither may start it; where it says nothing, both have to; where it says that one of the two
refuses, that one has to. In what starts, a program looks at a number of paths, and each has to be what the command
takes it for.

Usage: sudo python scripts/mounts_runtime_test.py --count 1000 [--from 0]   (needs gcc, runc and crun)
"""

from __future__ import annotations

import argparse
import collections
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from kube_noob.build import fits, mounts, oci

Obj = dict[str, Any]
Tree = dict[str, str | None]  # a path -> what the file holds, "->TARGET" for a link, None for a folder
PROBE = """#include <stdio.h>
#include <sys/stat.h>
int main(int n, char **a) {
  puts("RAN");
  for (int i = 1; i < n; i++) {
    struct stat s;
    puts(stat(a[i], &s) ? "none" : S_ISDIR(s.st_mode) ? "dir" : "file");
  }
  return 0;
}
"""
#: What each runtime refuses. The rest of what is said does not keep a container from starting.
NEITHER = {"image-proc", "image-sys", "mount-in-sys", "mount-loop", "mount-root", "mount-blocked", "mount-kind"}
REFUSES = {
    "runc": NEITHER | {"mount-proc", "mount-in-read-only", "mount-dev"},
    "crun": NEITHER | {"mount-loose", "image-dev", "mount-hides-its-link"},
}
PLACES = ["a", "b", "etc", "srv", "a/b", "srv/x", "etc/conf", "b/c", "a/b/c", "run", "var"]
MORE = [
    "etc/hosts", "a/x", "b/k", "srv/x/y", "etc/resolv.conf", "proc/z", "sys/z", "dev/z", "new", "new/er", "var/run",
]  # fmt: skip
TARGETS = [
    "/etc", "/srv/x", "/a", "b", "../b", "/nowhere", "/srv/none/deep", "/proc", "/proc/sys", "/sys", "/dev", "../../..",
    "/", "/run", "x", "/b/c", "/etc/conf", "none.conf", "./none/y", "../srv/none", "../none/z",
]  # fmt: skip


def an_image(r: random.Random) -> Tree:
    wanted: Tree = {}
    for _ in range(r.randint(1, 7)):
        place, kind = r.choice(PLACES), r.random()
        if kind < 0.4:
            wanted[f"{place}/f"] = "x"
        else:
            wanted[place] = "x" if kind < 0.55 else None if kind < 0.7 else f"->{r.choice(TARGETS)}"
    if r.random() < 0.04:
        wanted[r.choice(["proc", "sys", "dev"])] = r.choice(["->/a", "x"])
    out: Tree = {}
    for path, held in wanted.items():
        parts = path.split("/")
        above = ["/".join(parts[:i]) for i in range(1, len(parts))]
        if any(out.get(p) is not None for p in above) or any(p.startswith(f"{path}/") for p in out):
            continue
        out[path] = held
    return out


def files_of(tree: Tree) -> tuple[oci.ImageFiles, set[str]]:
    links = {p: v[2:] for p, v in tree.items() if v is not None and v.startswith("->")}
    files = {p: False for p, v in tree.items() if v is not None and p not in links} | {"probe": True}
    folders = {p for p, v in tree.items() if v is None}
    folders |= {p[:i] for p in tree for i, c in enumerate(p) if c == "/"}
    made = oci.ImageFiles("m", frozenset(), (), (), files=files, links=links, dirs=folders)
    return made, folders


def put(where: Path, tree: Tree) -> None:
    for path, held in tree.items():
        at = where / path
        at.parent.mkdir(parents=True, exist_ok=True)
        if held is None:
            at.mkdir(exist_ok=True)
        elif held.startswith("->"):
            at.symlink_to(held[2:])
        else:
            at.write_text(held, encoding="utf-8")


def a_pod(r: random.Random) -> tuple[Obj, dict[str, tuple[str, Tree, Obj]]]:
    volumes, asked, source = [], [], {}
    for i in range(r.randint(1, 3)):
        kind, name = r.choice(["configMap", "configMap", "emptyDir", "persistentVolumeClaim", "hostPath"]), f"v{i}"
        names = ["f", "k", "b", "x"] if kind == "configMap" else ["f", "k", "b/q", "c/z"]
        tree: Tree = dict.fromkeys(r.sample(names, r.randint(0, 3)), "v") if kind != "emptyDir" else {}
        inner = {"configMap": {"name": name}, "persistentVolumeClaim": {"claimName": name}}
        inner |= {"hostPath": {"path": "/x", "type": "Directory"}}
        path = f"/{r.choice(PLACES + MORE)}" if r.random() < 0.985 else "/"
        mount: Obj = {"name": name, "mountPath": path}
        if path in [m["mountPath"] for m in asked]:
            continue
        if kind == "configMap" and r.random() < 0.35:
            mount["subPath"] = r.choice(["f", "k", "zz"])
        if r.random() < 0.25:
            mount["readOnly"] = True
        volumes.append({"name": name, kind: inner.get(kind, {})})
        asked.append(mount)
        source[path] = (kind, tree, mount)
    spec: Obj = {"volumes": volumes, "containers": [{"volumeMounts": asked}]}
    spec["automountServiceAccountToken"] = r.random() < 0.5
    return spec, source


def bundle(
    home: Path, image: Tree, laid: list[mounts.Mount], source: Any, base: Obj, paths: list[str], made: Any
) -> None:
    shutil.rmtree(home, ignore_errors=True)
    root = home / "rootfs"
    root.mkdir(parents=True)
    put(root, image)
    shutil.copy(home.parent / "probe", root / "probe")
    config = json.loads(json.dumps(base))
    config["process"]["args"] = ["/probe", *(f"/{p}" for p in paths)]
    for i, m in enumerate(laid):
        at = home / f"volume{i}"
        kind, tree, asked = source.get(f"/{m.path}", ("", {}, {}))
        fixed = m.fixed if m.own else kind == "configMap" or asked.get("readOnly") is True
        inside = made.get(asked.get("name"), ()) if kind == "configMap" else ()
        part = asked.get("subPath")
        if m.folder is False or (part in tree and part not in {p.partition("/")[0] for p in inside}):
            at.write_text("v", encoding="utf-8")
        else:
            at.mkdir()
            put(at, {} if "subPath" in asked else tree)
            for inner in inside if "subPath" not in asked else ():
                first = at / inner.partition("/")[0]  # the kubelet makes it, and then no link of that name
                if first.is_file():
                    first.unlink()
                (at / inner).mkdir(parents=True, exist_ok=True)
        options = ["rbind", "rprivate", "ro" if fixed else "rw"]
        config["mounts"].append(
            {"destination": f"/{m.path}", "type": "bind", "source": str(at), "options": options}
        )  # fmt: skip
    (home / "config.json").write_text(json.dumps(config), encoding="utf-8")


def differs(seed: int, home: Path, base: Obj, seen: collections.Counter[str]) -> str:
    r = random.Random(seed)  # noqa: S311 - a test that can be repeated
    image = an_image(r)
    fs, _ = files_of(image)
    pod, source = a_pod(r)
    given: mounts.Given = {
        ("ConfigMap", "default", m["name"]): mounts.Source(dict.fromkeys(t, b"v"))
        for kind, t, m in source.values()
        if kind == "configMap"
    }
    volumes = mounts.Volumes(pod, "default", given)
    laid, told = mounts.of(pod["containers"][0], volumes)
    held = fits._Image(fs)
    view = mounts.View(fs, held.tree, held.names)
    mounts.lay(view, laid, told)
    files = fits._Files(held, view, fits._User(uid=0))
    sure, either = {f[0] for f in told.findings}, {o[0] for o in told.open}
    vague = {i for i, why in told.open if ", unless " in why} - sure
    guessed = any(" is held to have no" in note for note in told.told())
    seen.update(sure | either)
    paths = sorted(
        {p + s for p in [*PLACES, *MORE] for s in ("", "/f", "/k", "/x") if p[:4] not in ("proc", "sys/", "dev/")}
    )
    for runtime, refused in REFUSES.items():
        bundle(home, image, laid, source, base, paths, volumes.made)
        done = subprocess.run([runtime, "--root", str(home.parent / runtime), "run", home.parent.name], cwd=home,
                              capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
        ran = done.stdout.startswith("RAN\n")
        seen["started" if ran else "refused"] += 1
        wrong = ""
        if ran and refused & ((sure | either) - vague):
            wrong = "it was said not to start"
        elif not ran and guessed and "ot a directory" in done.stderr:
            seen["a guess was wrong, and was told as one"] += 1
        elif not ran and not refused & (sure | either):
            # /proc has no such path, which crun wants; and a link at /dev leads runc wherever it does
            if not (runtime == "crun" and "mount-proc" in either) and "image-dev" not in sure | either:
                wrong = f"nothing was said of that: {done.stderr.strip()[-300:]}"
        elif ran:
            for path, real in zip(paths, done.stdout.split("\n")[1:], strict=False):
                way = view.walk(path).how
                look = files.look(f"/{path}").how
                if {"blocked": "none", "loop": "none"}.get(way, way) not in ("unknown", real) or (
                    look != "covered" and (look != "gone") is not (real == "file")
                ):
                    wrong = f"/{path} is {real}, and was taken for {way} ({look})"
                    break
        if wrong:
            rows = [(m.path, m.name, m.at) for m in laid]
            return f"{seed} {runtime}: {wrong}\n  image {image}\n  mounts {rows}\n  said {sorted(sure | either)}"
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--from", type=int, default=0, dest="first")
    a = parser.parse_args()
    top = Path(tempfile.mkdtemp(prefix="mounts-runtime-"))
    (top / "probe.c").write_text(PROBE, encoding="utf-8")
    for words in (["gcc", "-static", "-o", "probe", "probe.c"], ["runc", "spec"]):
        subprocess.run(words, cwd=top, check=True)
    base = json.loads((top / "config.json").read_text(encoding="utf-8"))
    base["ociVersion"] = "1.0.2"  # an older crun does not know the version of a newer runc
    base["process"]["terminal"] = False
    base["root"]["readonly"] = False
    base["linux"].pop("resources", None)
    base["linux"]["namespaces"] = [n for n in base["linux"]["namespaces"] if n["type"] != "cgroup"]
    base["mounts"] = [m for m in base["mounts"] if m["destination"] != "/sys/fs/cgroup"]
    seen: collections.Counter[str] = collections.Counter()
    bad = 0
    for seed in range(a.first, a.first + a.count):
        if wrong := differs(seed, top / "bundle", base, seen):
            bad += 1
            print(wrong)
            print(f"::error title=mounts::{wrong.splitlines()[0]}")
    print(f"{a.count} pods, {bad} differ; {dict(seen.most_common())}")
    missing = (REFUSES["runc"] | REFUSES["crun"] | {"started", "refused", "mount-hidden", "mount-moved"}) - set(seen)
    missing -= {"mount-dev"}  # it wants two rare things at once
    if a.count >= 500 and missing:
        print(f"::error title=mounts::never came up: {sorted(missing)}")
        return 1
    shutil.rmtree(top, ignore_errors=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
