"""Hold `kube-noob posture kubelet` to a real kubelet (G653).

Usage (in CI, on a kind cluster): python scripts/kubelet_kind_test.py

It gives the kubelet of a node different files, drop-in files and flags and starts it again each time. The command reads
copies of them and says what they add up to; the kubelet itself says what it uses (`/configz`). The two must agree on
every setting. Then a file is changed and the kubelet is not started again, which the command must notice.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from kube_noob import kubelet
from kube_noob.cli import _drop_ins
from kube_noob.yamlio import load_documents

KUBECTL = shutil.which("kubectl") or "kubectl"
DOCKER = shutil.which("docker") or "docker"
CONFIG, FOLDER, EXTRA = "/var/lib/kubelet/config.yaml", "/etc/kubernetes/kn.d", "/etc/default/kubelet"
UNIT = "/etc/systemd/system/kubelet.service.d/99-kn.conf"
HEAD = {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration"}
Obj = dict[str, Any]


def run(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=120, check=False)
    if check and done.returncode:
        raise SystemExit(f"::error title=posture kubelet setup::{' '.join(args)[:200]}: {done.stderr[:800]}")
    return done.stdout


def on(node: str, script: str, check: bool = True, stdin: str | None = None) -> str:
    return run(
        DOCKER, "exec", *(["-i"] if stdin is not None else []), node, "sh", "-c", script, check=check, stdin=stdin
    )


def start(node: str) -> tuple[str, str]:
    """Start the kubelet again: (its command line, its answer of /configz)."""
    on(node, "systemctl daemon-reload; systemctl reset-failed kubelet; systemctl restart kubelet")
    for _ in range(60):
        time.sleep(2)
        pid = on(node, "pidof kubelet", check=False).strip()
        held = run(KUBECTL, "get", "--raw", f"/api/v1/nodes/{node}/proxy/configz", check=False).strip()
        if pid and held and on(node, "pidof kubelet", check=False).strip() == pid:
            return on(node, f"cat /proc/{pid}/cmdline"), held
    log = on(node, "journalctl -u kubelet --no-pager -n 20", check=False)
    raise SystemExit(f"::error title=posture kubelet setup::the kubelet did not come back: {log[-1500:]}")


def main() -> int:
    node = run(KUBECTL, "get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
    original, extra = on(node, f"cat {CONFIG}"), on(node, f"cat {EXTRA}", check=False)
    unit = on(node, "systemctl cat kubelet")
    base = load_documents(original)[0].data
    on(node, f"mkdir -p {FOLDER}")
    bad = 0

    def expect(title: str, ok: bool, detail: str) -> None:
        nonlocal bad
        bad += not ok
        print(f"::{'notice' if ok else 'error'} title=posture kubelet {title}::{'ok' if ok else 'FAIL'} {detail[:900]}")

    def give(config: Obj, dropins: dict[str, Obj], flags: str) -> None:
        on(node, f"cat > {CONFIG}", stdin=json.dumps(config))
        on(node, f"rm -rf {FOLDER}; mkdir -p {FOLDER}/sub")
        for name, held in dropins.items():
            on(node, f"cat > {FOLDER}/{name}", stdin=json.dumps({**HEAD, **held}))
        on(node, f"cat > {EXTRA}", stdin=f"{extra.strip()} {flags}\n")

    def read(cmdline: str, running: str | None) -> Obj:
        """What the command makes of copies of what is on the node now."""
        with tempfile.TemporaryDirectory() as held:
            saved = Path(held) / "d.tar"
            with saved.open("wb") as out:
                subprocess.run([DOCKER, "exec", node, "tar", "-C", FOLDER, "-cf", "-", "."], stdout=out, check=True)
            copy = Path(held) / "d"
            shutil.unpack_archive(saved, copy, "tar", filter="data")
            given = kubelet.Sources(
                cmdline=cmdline,
                config=(CONFIG, load_documents(on(node, f"cat {CONFIG}"))) if f"--config={CONFIG}" in cmdline else None,
                dropins=_drop_ins(str(copy)) if "--config-dir" in cmdline else None,
                running=("configz", load_documents(running)) if running else None,
            )
            return kubelet.report(given)

    def value(r: Obj, name: str) -> str:
        return next((x["value"] for x in r["settings"] if x["setting"] == name), "")

    def agrees(title: str, wanted: dict[str, str]) -> Obj:
        cmdline, running = start(node)
        r = read(cmdline, running)
        apart = [f["title"] for f in r["findings"] if f["acceptAs"].startswith("running:")]
        open_ = [u["what"] for u in r["notDetermined"]]
        got = {k: value(r, k) for k in wanted}
        detail = f"{len(r['settings'])} settings; differ: {apart}; not determined: {open_}; {got}"
        expect(title, not apart and not open_ and got == wanted, detail)
        return r

    agrees("as kind made it", {})
    dropins: dict[str, Obj] = {
        "10-a.conf": {"maxPods": 55, "evictionHard": {"memory.available": "120Mi"}, "readOnlyPort": 10255,
                      "featureGates": {"CPUManagerPolicyBetaOptions": True}, "podPidsLimit": 4000},
        "20-b.yaml": {"maxPods": 70},
        "30-c.conf": {"readOnlyPort": 0, "seccompDefault": True, "evictionHard": {"nodefs.available": "3%"}},
        "sub/05.conf": {"maxPods": 60, "streamingConnectionIdleTimeout": "30m", "eventBurst": 7},
        "sub/06.conf": {"eventBurst": 0},
    }  # fmt: skip
    give(base, dropins, f"--config-dir={FOLDER}")
    r = agrees(
        "drop-in files",
        {"maxPods": "60", "readOnlyPort": "0", "seccompDefault": "true", "podPidsLimit": "4000", "eventBurst": "100"},
    )
    ignored = [f["acceptAs"] for f in r["findings"] if f["acceptAs"].startswith("not-read:20-b.yaml")]
    expect("a file that is not read", len(ignored) == 1, f"{ignored}")

    flags = (
        f"--config-dir={FOLDER} --max-pods=44 --read_only_port 10255 --streaming-connection-idle-timeout=90m "
        "--feature-gates=CPUManagerPolicyAlphaOptions=true --eviction-hard=memory.available<111Mi "
        "--system-reserved=memory=101Mi --allowed-unsafe-sysctls=net.core.somaxconn,kernel.msg* "
        "--protect-kernel-defaults=false --event-qps=0"
    )
    give(base, dropins, flags)
    agrees("flags", {"maxPods": "44", "readOnlyPort": "10255", "systemReserved": "{'memory': '101Mi'}"})

    without = {k: v for k, v in base.items() if k not in ("authorization", "authentication", "apiVersion", "kind")}
    without["authentication"] = {"x509": base["authentication"]["x509"]}
    give(base, {"10-all.conf": without}, "")
    line = next(x for x in reversed(unit.split("\n")) if x.startswith("ExecStart=/"))
    program = line.partition("=")[2].split()[0]
    only = (
        f"ExecStart={program} $KUBELET_KUBECONFIG_ARGS $KUBELET_KUBEADM_ARGS $KUBELET_EXTRA_ARGS --config-dir={FOLDER}"
    )
    on(node, f"cat > {UNIT}", stdin=f"[Service]\nExecStart=\n{only}\n")
    open_to_all = {
        "authentication.anonymous.enabled": "true",
        "authorization.mode": "AlwaysAllow",
        "readOnlyPort": "10255",
    }
    r = agrees("drop-in files without --config", open_to_all)
    ids = {f["acceptAs"].partition("@")[0] for f in r["findings"]}
    got = on(node, "curl -sk -m 10 -o /dev/null -w '%{http_code}' https://127.0.0.1:10250/pods", check=False)
    expect("it is open then", "kubelet-open" in ids and got == "200", f"{sorted(ids)}; without a sign-in: {got}")
    on(node, f"rm {UNIT}")

    # With other capitals: the first file is read by one decoder and the merged ones by another.
    give({**base, "readonlyPort": 10255}, {}, "")
    held = json.loads(start(node)[1])["kubeletconfig"]
    expect("other capitals in the file", not held.get("readOnlyPort"), f"readOnlyPort: {held.get('readOnlyPort')}")
    give(base, {"10-a.conf": {"readonlyPort": 10255}}, f"--config-dir={FOLDER}")
    held = json.loads(start(node)[1])["kubeletconfig"]
    expect(
        "other capitals in a drop-in", held.get("readOnlyPort") == 10255, f"readOnlyPort: {held.get('readOnlyPort')}"
    )

    give(base, {}, "")
    cmdline, running = start(node)
    on(node, f"cat > {CONFIG}", stdin=json.dumps({**base, "maxPods": 33, "podPidsLimit": 2000}))
    r = read(cmdline, running)
    seen = sorted(f["acceptAs"].partition("@")[0] for f in r["findings"] if f["acceptAs"].startswith("running:"))
    expect("changed and not started again", seen == ["running:maxPods", "running:podPidsLimit"], f"{seen}")

    on(node, f"cat > {CONFIG}", stdin=original)
    on(node, f"rm -rf {FOLDER}; cat > {EXTRA}", stdin=extra)
    start(node)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
