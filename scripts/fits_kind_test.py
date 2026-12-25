#!/usr/bin/env python3
"""Hold `kube-noob build fits` to a real node (G650, G668).

It builds a few images, asks the command about pods that use them, and then starts the same pods on a kind cluster. What
it says does not fit must not run there, and what it says fits must.

Usage: python scripts/fits_kind_test.py --cluster kn   (needs docker, gcc, kind and kubectl)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from kube_noob.build import fits

Obj = dict[str, Any]
SPACE, NAME = "kn-fits", "kn-fits"
BASE = "mirror.gcr.io/library/busybox:1.36-musl"
DOCKERFILE = f"""FROM {BASE}
COPY files/ /srv/bin/
RUN adduser -D -u 1000 app && addgroup -g 2000 more && addgroup app more \\
 && chmod 0755 /srv/bin/* && chmod 0644 /srv/bin/plain && chown 1000:1000 /srv/bin/mine && chmod 0700 /srv/bin/mine \\
 && chgrp 2000 /srv/bin/ours && chmod 0750 /srv/bin/ours && mkdir -m 0700 /closed && cp /srv/bin/ok /closed/ok \\
 && chown 1000 /closed && mkdir /app && cp /srv/bin/linked /srv/bin/bare /srv/bin/static /app/ \\
 && cp /srv/bin/static /app/shut && chmod 0644 /app/shut && chmod 0711 /srv/bin/unread \\
 && cp /srv/bin/ok /srv/bin/zero && chmod 0750 /srv/bin/zero && ln -s /app/static /srv/bin/link \\
 && ln -s /nowhere /srv/bin/broken
RUN cd /srv/bin && for f in low later far raw; do cp static caps-$f; done \
 && ./give caps-low 1 10 && ./give caps-later 0 10 && ./give caps-far 1 14 && ./give caps-raw 1 13 \
 && ln caps-low caps-twin && rm give
RUN echo image > /etc/app.conf && mkdir -p /etc/app.d /srv/data /srv/app/data && echo x > /etc/app.d/x \
 && ln -s /srv/data /moved && ln -s /srv/app/data /moved-in && ln -s /nowhere /hollow && ln -s /nofile /hollow-file \
 && ln -s none.conf /etc/linked.conf && ln -s /proc/sys /state && ln -s /round /round && ln -s /srv /srv/back
ENV PATH=/srv/bin:/bin:/usr/bin
WORKDIR /srv
"""
#: What setcap does, for an image that has none: give a file one capability, from its start (1) or not (0)
GIVE = """#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/xattr.h>
int main(int n, char **a) {
  uint32_t v[5] = {0x02000000u | (n > 3 && atoi(a[2])), n > 3 ? 1u << atoi(a[3]) : 0, 0, 0, 0};
  if (n < 4 || setxattr(a[1], "security.capability", v, sizeof v, 0)) { perror("give"); return 1; }
  return 0;
}
"""
#: What each image adds to the first one
IMAGES = {
    "base": "",
    "app": "USER app\n",
    "number": "USER 1000\n",
    "gone": "USER gone\n",
    "group": "USER app:nobodys\n",
    "large": "USER 3000000000\n",
    "nopath": "ENV PATH=\n",
    "silent": "CMD []\n",
    "volume": "RUN mkdir -p /kept/in /srv/deep && cp /app/static /kept/in/ && ln -s /srv/data /srv/deep/link\n"
    "VOLUME /kept/in /srv/deep/link\n",
    "entry": 'ENTRYPOINT ["ok"]\nCMD ["x"]\n',
}
WAITS = ["sleep", "600"]
#: What containerd, which kind has, and CRI-O do differently, and whether it runs here: the answer is not determined
EITHER = {
    "cap-of-one-runtime": True, "cap-prefixed": False, "mount-to-nothing": True, "mount-in-proc": False,
    "mount-fixed-over-etc": False, "mount-filled-by-another": True,
    "volume-in-fixed": False, "volume-over-the-program": True, "volume-behind-a-link": False,
    "mount-part-of-proc": False, "mount-last-words-in-fixed": False, "mount-written-by-init": True,
    "mount-relative-link": True, "mount-without-a-slash": False,
}  # fmt: skip
HOST = {"net": "/proc/sys/net", "proc": "/proc", "bpf": "/sys/fs/bpf"}
CONF = {
    "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "conf", "namespace": SPACE},
    "data": {"app.conf": "mounted\n", "run": "#!/bin/sh\nexit 0\n"},
}  # fmt: skip


def run(*words: str, cwd: Path | None = None, stdin: str | None = None) -> str:
    tool = shutil.which(words[0]) or words[0]
    p = subprocess.run([tool, *words[1:]], capture_output=True, text=True, timeout=300, check=False, cwd=cwd,
                       input=stdin)  # fmt: skip
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(words)[:200]}: {p.stderr.strip()[-800:]}")
    return p.stdout


def files(home: Path) -> None:
    """The programs of the images. Each of them does nothing and ends well, when it can start."""
    at = home / "files"
    at.mkdir()
    (home / "ok.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    (home / "give.c").write_text(GIVE, encoding="utf-8")
    run("gcc", "-static", "-o", str(at / "give"), "give.c", cwd=home)
    run("gcc", "-static", "-o", str(at / "static"), "ok.c", cwd=home)
    run("gcc", "-o", str(at / "linked"), "ok.c", cwd=home)
    other = bytearray((at / "static").read_bytes())
    other[18:20] = b"\xb7\x00"  # says it is for arm64
    (at / "other").write_bytes(other)
    fine = "#!/bin/sh\nexit 0\n"
    texts = dict.fromkeys(("ok", "plain", "mine", "ours", "unread"), fine)
    texts |= {"bash": "#!/bin/bash\nexit 0\n", "env": "#!/usr/bin/env sh\nexit 0\n", "last": "#!/bin/sh"}
    texts |= {
        "python": "#!/usr/bin/env python3\n",
        "windows": "#!/bin/sh\r\nexit 0\r\n",
        "bare": "exit 0\n",
        "empty": "",
    }
    texts |= {"by-shut": "#!/app/shut\n", "by-linked": "#!/app/linked\n", "by-other": "#!/srv/bin/other\n"}
    texts |= {"by-caps": "#!/srv/bin/caps-low\n"}
    texts |= {"env-more": "#!/usr/bin/env sh -e\nexit 0\n", "env-linked": "#!/usr/bin/env linked\n"}
    texts |= {"by-self": "#!/srv/bin/by-self\n", "no-name": "#!\n", "tab": "#!/bin/sh\x0b-e\nexit 0\n"}
    for name, text in texts.items():
        (at / name).write_bytes(text.encode())


def cases() -> dict[str, tuple[str, Obj]]:
    """name -> (the image, what the container adds). Its command ends at once and well, or it waits to become ready."""

    def user(uid: int, **more: Any) -> Obj:
        return {"securityContext": {"runAsUser": uid, **more}}

    def caps(uid: int | None = None, **asked: list[str]) -> Obj:
        return {"securityContext": {"capabilities": asked, **({} if uid is None else {"runAsUser": uid})}}

    def ready(*command: str, probe: str = "readinessProbe") -> Obj:
        return {"command": WAITS, probe: {"exec": {"command": list(command)}, "periodSeconds": 1}}

    path = [{"name": "PATH", "value": "/bin"}]
    commands = {
        "found": ["ok"], "absolute": ["/srv/bin/ok"], "relative": ["bin/ok"], "dot": ["./bin/ok"], "missing": ["gone"],
        "missing-path": ["/bin/gone"], "folder": ["/srv"], "static": ["static"], "linked": ["linked"],
        "other": ["other"], "bash": ["bash"], "env": ["env"], "python": ["python"], "windows": ["windows"],
        "bare": ["bare"], "empty": ["empty"], "plain": ["plain"], "in-shell": ["sh", "-c", "ok"],
        "in-shell-missing": ["sh", "-c", "gone --now"], "dashes": ["sh", "-c", "--", "true"],
        "dashes-missing": ["sh", "-c", "--", "gone"], "in-shell-bare": ["sh", "-c", "/srv/bin/bare"],
        "in-shell-empty": ["sh", "-c", "/srv/bin/empty"], "elsewhere": ["/app/static"],
        "elsewhere-linked": ["/app/linked"], "elsewhere-bare": ["/app/bare"], "by-shut": ["by-shut"],
        "by-linked": ["by-linked"], "by-other": ["by-other"], "by-self": ["by-self"], "env-more": ["env-more"],
        "env-linked": ["env-linked"], "no-name": ["no-name"], "tab": ["tab"], "last": ["last"], "link": ["link"],
        "broken": ["broken"], "slash": ["/srv/bin/ok/"], "no-such-folder": ["/none/../srv/bin/ok"],
        "through-a-file": ["/srv/bin/ok/../ok"], "up": ["/srv/bin/../bin/ok"],
        "with-o": ["sh", "-o", "errexit", "-c", "ok"],
    }  # fmt: skip
    out: dict[str, tuple[str, Obj]] = {k: ("base", {"command": v}) for k, v in commands.items()}
    out |= {
        "cap": ("base", {"command": ["caps-low"]}),
        "cap-dropped": ("base", {"command": ["caps-low"], **caps(drop=["ALL"])}),
        "cap-dropped-alone": ("base", {"command": ["caps-low"], **caps(drop=["NET_BIND_SERVICE"])}),
        "cap-dropped-another": ("base", {"command": ["caps-low"], **caps(drop=["CHOWN"])}),
        "cap-given-back": ("base", {"command": ["caps-low"], **caps(drop=["ALL"], add=["NET_BIND_SERVICE"])}),
        "cap-by-user": ("base", {"command": ["caps-low"], **user(1000)}),
        "cap-by-user-dropped": ("base", {"command": ["caps-low"], **caps(1000, drop=["ALL"])}),
        "cap-no-new-rights": ("base", {"command": ["caps-low"], **user(1000, allowPrivilegeEscalation=False)}),
        "cap-not-from-start": ("base", {"command": ["caps-later"], **caps(drop=["ALL"])}),
        "cap-not-by-default": ("base", {"command": ["caps-far"]}),
        "cap-added": ("base", {"command": ["caps-far"], **caps(add=["IPC_LOCK"])}),
        "cap-privileged": ("base", {"command": ["caps-far"], "securityContext": {"privileged": True}}),
        "cap-prefixed": ("base", {"command": ["caps-far"], **caps(add=["CAP_IPC_LOCK"], drop=["ALL"])}),
        "cap-of-one-runtime": ("base", {"command": ["caps-raw"]}),
        "cap-other-name": ("base", {"command": ["caps-twin"], **caps(drop=["ALL"])}),
        "cap-in-shell": ("base", {"command": ["sh", "-c", "caps-low"], **caps(drop=["ALL"])}),
        "cap-interpreter": ("base", {"command": ["by-caps"]}),
        "cap-interpreter-dropped": ("base", {"command": ["by-caps"], **caps(drop=["ALL"])}),
        "own-path": ("base", {"command": ["ok"], "env": path}),
        "own-path-found": ("base", {"command": ["true"], "env": path}),
        "mine": ("base", {"command": ["mine"], **user(1000)}),
        "not-mine": ("base", {"command": ["mine"], **user(1001)}),
        "ours-by-image": ("base", {"command": ["ours"], **user(1000)}),
        "not-ours": ("base", {"command": ["ours"], **user(1001)}),
        "ours-by-pod": ("base", {"command": ["ours"], **user(1001, runAsGroup=2000)}),
        "closed": ("base", {"command": ["/closed/ok"], **user(1000)}),
        "closed-to-root": ("base", {"command": ["/closed/ok"]}),
        "closed-to-weak-root": (
            "base",
            {"command": ["/closed/ok"], "securityContext": {"capabilities": {"drop": ["ALL"]}}},
        ),
        "unread": ("base", {"command": ["unread"], **user(1000)}),
        "unread-by-root": ("base", {"command": ["unread"]}),
        "not-group-zero": ("base", {"command": ["zero"], **user(1000)}),
        "relative-path": ("base", {"command": ["ok"], "env": [{"name": "PATH", "value": "bin:/srv/bin:/bin"}]}),
        "relative-in-shell": (
            "base",
            {"command": ["/bin/sh", "-c", "ok"], "env": [{"name": "PATH", "value": "bin:/bin"}]},
        ),
        "empty-path": ("nopath", {"command": ["true"]}),
        "empty-path-full": ("nopath", {"command": ["/bin/true"]}),
        "large-user": ("large", {"command": ["ok"]}),
        "nonroot-large": ("large", {"command": ["ok"], "securityContext": {"runAsNonRoot": True}}),
        "user-name": ("app", {"command": ["ok"]}),
        "user-gone": ("gone", {"command": ["ok"]}),
        "user-gone-overruled": ("gone", {"command": ["ok"], **user(5)}),
        "group-gone": ("group", {"command": ["ok"]}),
        "nonroot-name": ("app", {"command": ["ok"], "securityContext": {"runAsNonRoot": True}}),
        "nonroot-number": ("number", {"command": ["ok"], "securityContext": {"runAsNonRoot": True}}),
        "nonroot-root": ("base", {"command": ["ok"], "securityContext": {"runAsNonRoot": True}}),
        "silent": ("silent", {}),
        "entry": ("entry", {}),
        "entry-args": ("entry", {"args": ["gone"]}),
        "args-only": ("silent", {"args": ["ok"]}),
        "ready": ("base", ready("ok")),
        "ready-missing": ("base", ready("gone")),
        "ready-line": ("base", ready("sh", "-c", "ok || exit 1")),
        "ready-line-missing": ("base", ready("sh", "-c", "curl -f http://localhost || exit 1")),
        "startup-missing": ("base", ready("gone", probe="startupProbe")),
        "hook": ("base", {"command": WAITS, "lifecycle": {"postStart": {"exec": {"command": ["ok"]}}}}),
        "hook-missing": ("base", {"command": WAITS, "lifecycle": {"postStart": {"exec": {"command": ["gone"]}}}}),
    }
    return out


def mount_cases() -> dict[str, tuple[str, Obj]]:
    """Pods with volumes. Where a container starts and finds no file, its command says so."""

    def case(
        command: Any, *mounts: tuple[str, str], mode: int | None = None, image: str = "base", ends: str = "", **pod: Any
    ) -> tuple[str, Obj]:
        """Each mount is (the volume, or volume:subPath, and where)."""
        words = command if isinstance(command, list) else ["sh", "-c", command]
        conf: Obj = {"name": "conf", **({"defaultMode": mode} if mode is not None else {})}
        held = [
            {"name": "conf", "configMap": conf},
            {"name": "empty", "emptyDir": {}},
            {"name": "more", "emptyDir": {}},
        ]
        rows = []
        for what, where in mounts:
            name, _, part = what.partition(":")
            rows.append({"name": name, "mountPath": where, **({"subPath": part} if part else {})})
        held += [{"name": n, "hostPath": {"path": p}} for n, p in HOST.items()]
        lacks: Obj = {"name": "conf", "items": [{"key": "gone", "path": "x"}]}
        held += [{"name": "lost", "configMap": lacks}, {"name": "may", "configMap": {**lacks, "optional": True}}]
        deep: Obj = {"name": "conf", "items": [{"key": "run", "path": "a/run", "mode": 0o755}]}
        held += [{"name": "deep", "configMap": deep}]
        last = {"terminationMessagePath": ends} if ends else {}
        used = {r["name"] for r in rows} | ({"empty"} if pod.get("initContainers") else set())
        volumes = [v for v in held if v["name"] in used]
        return image, {"command": words, "volumeMounts": rows, "pod": {"volumes": volumes, **pod}, **last}

    copy: Obj = {"name": "copy", "image": f"{NAME}:base", "imagePullPolicy": "Never"}
    copy |= {"command": ["cp", "/app/static", "/to"], "volumeMounts": [{"name": "empty", "mountPath": "/to"}]}
    render = {**copy, "command": ["sh", "-c", "echo mounted > /to/app.conf"]}
    return {
        "volume-alone": case(["/kept/in/static"], image="volume"),
        "volume-in-fixed": case(["ok"], ("conf", "/kept"), image="volume"),
        "volume-in-empty": case(["ok"], ("empty", "/kept"), image="volume"),
        "volume-over-the-program": case(["/kept/in/static"], ("empty", "/kept"), image="volume"),
        "volume-behind-a-link": case("test -f /srv/data/app.conf", ("conf", "/srv/data"), image="volume"),
        "mount-no-such-key": case(WAITS, ("lost", "/x")),
        "mount-no-such-key-but-optional": case(["ok"], ("may", "/x")),
        "mount-part-of-proc": case(["ok"], ("net", "/proc/sys/net")),
        "mount-proc": case(["ok"], ("proc", "/proc")),
        "mount-bpf": case(["ok"], ("bpf", "/sys/fs/bpf")),
        "mount-on-a-file-of-proc": case(["ok"], ("empty", "/proc/cpuinfo")),
        "mount-last-words-on-a-folder": case(["ok"], ends="/srv"),
        "mount-last-words-in-fixed": case(["ok"], ("conf", "/conf"), ends="/conf/term"),
        "mount-written-by-init": case(
            "grep -q mounted /etc/app.conf", ("empty:app.conf", "/etc/app.conf"), initContainers=[render]
        ),
        "mount-relative-link": case("test -f /etc/none.conf", ("conf:app.conf", "/etc/linked.conf")),
        "mount-all-on-a-file": case(["ok"], ("conf", "/etc/app.conf")),
        "mount-key-on-a-file": case("grep -q mounted /etc/app.conf", ("conf:app.conf", "/etc/app.conf")),
        "mount-no-key-on-a-file": case(["ok"], ("conf:gone", "/etc/app.conf")),
        "mount-no-key": case("test -f /new.conf", ("conf:gone", "/new.conf")),
        "mount-key-on-a-folder": case(["ok"], ("conf:app.conf", "/etc/app.d")),
        "mount-below-a-file": case(["ok"], ("empty", "/etc/app.conf/x")),
        "mount-moved": case("test -f /srv/data/app.conf", ("conf", "/moved")),
        "mount-moved-below": case("test -f /srv/data/new/app.conf", ("conf", "/moved/new")),
        "mount-to-nothing": case("test -f /nowhere/app.conf", ("conf", "/hollow")),
        "mount-key-to-nothing": case("test -f /nofile", ("conf:app.conf", "/hollow-file")),
        "mount-in-proc": case(["ok"], ("empty", "/state")),
        "mount-in-a-circle": case(["ok"], ("empty", "/round")),
        "mount-on-root": case(["ok"], ("empty", "/")),
        "mount-inside-fixed": case(["ok"], ("conf", "/conf"), ("empty", "/conf/cache")),
        "mount-key-inside-fixed": case(WAITS, ("conf", "/conf"), ("conf:app.conf", "/conf/extra.conf")),
        "mount-key-over-a-key": case(WAITS, ("conf", "/conf"), ("conf:run", "/conf/app.conf")),
        "mount-empty-over-a-key": case(WAITS, ("conf", "/conf"), ("empty", "/conf/app.conf")),
        "mount-the-key-over-itself": case(
            "test -f /conf/app.conf", ("conf", "/conf"), ("conf:app.conf", "/conf/app.conf")
        ),
        "mount-below-a-key": case(WAITS, ("conf:run/x", "/x")),
        "mount-without-a-slash": case(WAITS, ("conf", "conf"), ("empty", "/conf/cache")),
        "mount-beside-a-deep-key": case(["/conf/a/run"], ("deep", "/conf"), ("empty", "/conf/a/c")),
        "mount-of-a-deep-key": case(["/conf/a/run"], ("deep", "/conf"), ("empty", "/conf/b/c")),
        "mount-deep-inside-fixed": case(["ok"], ("conf", "/conf"), ("empty", "/conf/a/b"), ("more", "/conf/a/b/c")),
        "mount-inside-empty": case("test -f /work/conf/app.conf", ("conf", "/work/conf"), ("empty", "/work")),
        "mount-fixed-over-etc": case(["ok"], ("conf", "/etc")),
        "mount-empty-over-etc": case("test -f /etc/hosts", ("empty", "/etc")),
        "mount-hidden": case("test -f /srv/app/data/app.conf", ("conf", "/moved-in"), ("empty", "/srv/app")),
        "mount-not-hidden": case("test -f /srv/app/data/app.conf", ("conf", "/srv/app/data"), ("empty", "/srv/app")),
        "mount-twice": case("test -f /twice/app.conf", ("conf", "/twice"), ("empty", "/twice/")),
        "mount-over-its-link": case("test -f /srv/back/app.conf", ("conf", "/srv/back")),
        "mount-over-the-program": case(["/app/static"], ("empty", "/app")),
        "mount-filled-by-another": case(["/app/static"], ("empty", "/app"), initContainers=[copy]),
        "mount-over-the-shell": case(["/srv/bin/ok"], ("empty", "/bin")),
        "script-of-a-map": case(["/scripts/run"], ("conf", "/scripts")),
        "script-of-a-map-allowed": case(["/scripts/run"], ("conf", "/scripts"), mode=0o755),
        "script-of-a-map-read": case(["sh", "/scripts/run"], ("conf", "/scripts")),
        "script-of-a-map-roots": case(
            ["/scripts/run"], ("conf", "/scripts"), mode=0o550, securityContext={"runAsUser": 1001, "runAsGroup": 1001}
        ),
        "script-of-a-map-groups": case(
            ["/scripts/run"], ("conf", "/scripts"), mode=0o550, securityContext={"runAsUser": 1001, "fsGroup": 2000}
        ),
    }


def pod(name: str, image: str, more: Obj) -> Obj:
    more = dict(more)
    outer = more.pop("pod", {})
    box = {"name": "c", "image": f"{NAME}:{image}", "imagePullPolicy": "Never", **more}
    spec = {"restartPolicy": "Never", "terminationGracePeriodSeconds": 0, "containers": [box], **outer}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": SPACE}, "spec": spec}


def works(status: Obj, waits: bool) -> bool | None:
    """Whether the container did what it was started for, None while that is open."""
    held = (status.get("containerStatuses") or [{}])[0]
    state = held.get("state", {})
    if done := state.get("terminated"):
        return bool(done.get("exitCode") == 0 and not waits)
    if state.get("waiting", {}).get("reason") in (
        "CreateContainerError", "CreateContainerConfigError", "RunContainerError", "CrashLoopBackOff",
    ):  # fmt: skip
        return False
    return True if waits and held.get("ready") else None


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--cluster", required=True)
    cluster = parser.parse_args().cluster
    home = Path(tempfile.mkdtemp(prefix="fits-kind-"))
    files(home)
    for tag, more in IMAGES.items():
        (home / "Dockerfile").write_text(DOCKERFILE + more, encoding="utf-8")
        run("docker", "build", "-q", "-t", f"{NAME}:{tag}", str(home))
        run("docker", "save", "-o", str(home / f"{tag}.tar"), f"{NAME}:{tag}")
        with tarfile.open(home / f"{tag}.tar") as tar:
            tar.extractall(home / tag, filter="data")
    run("kind", "load", "docker-image", *(f"{NAME}:{t}" for t in IMAGES), "--name", cluster)
    asked = cases() | mount_cases()
    pods = {k: pod(k, image, more) for k, (image, more) in asked.items()}
    said = {k: fits.report(home / image, [pods[k], CONF], [f"{NAME}:{image}"]) for k, (image, _) in asked.items()}
    run("kubectl", "create", "namespace", SPACE)
    for _ in range(60):  # its default account follows the namespace
        if "default" in run("kubectl", "-n", SPACE, "get", "serviceaccounts", "-o", "name"):
            break
        time.sleep(1)
    run(
        "kubectl",
        "apply",
        "-f",
        "-",
        stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": [CONF, *pods.values()]}),
    )
    waits = {k for k, (_, more) in asked.items() if more.get("command") == WAITS}
    got: dict[str, bool | None] = {}
    first = 0.0
    while len(got) < len(pods):
        held = json.loads(run("kubectl", "-n", SPACE, "get", "pods", "-o", "json"))["items"]
        for p in held:
            name = p["metadata"]["name"]
            if name not in got and (now := works(p.get("status", {}), name in waits)) is not None:
                got[name] = now
        left = set(pods) - set(got)
        if left <= waits:  # these have run for a while and are not ready: they will not be
            first = first or time.monotonic()
            if time.monotonic() - first > 45:
                got |= dict.fromkeys(left, False)
        time.sleep(2)
    differ = 0
    for name in pods:
        verdict = said[name]["verdict"]
        right = verdict == ("fits" if got[name] else "does-not-fit")
        if name in EITHER:
            right = verdict == "not-determined" and got[name] is EITHER[name]
        differ += not right
        found = [f["title"] for c in said[name]["containers"] for f in c["findings"]]
        does = "works" if got[name] else "does not"
        print(f"{'ok  ' if right else 'FAIL'} {name}: {verdict}, and it {does} {found[:1]}")
        if not right:
            print(f"::error title=build fits::{name}: {verdict}, and on the node it {does}")
    print(f"{len(pods)} pods, {differ} differ")
    return 1 if differ or not any(got.values()) or all(got.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
