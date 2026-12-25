"""Hold `kube-noob posture runtime` to real container runtimes (G654).

Usage (in CI): python scripts/runtime_node_test.py kind | releases DIR | crio | policy

kind: on a node of a kind cluster it reads what containerd prints of itself and what `crictl info` says of the running
one. Then it changes the settings and asks again before and after containerd is started: the command has to notice both,
and what it says is open has to be so from the outside.
releases: containerd as it was released, one in each directory of DIR beside crictl, without a cluster: which settings
make it answer Kubernetes' calls on a TCP address, and which part of a file each version prints.
crio: the same for a CRI-O that runs on this machine.
policy: signature policies, each held to what `skopeo copy --policy` does with the image.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

from kube_noob import node_runtime

Obj = dict[str, Any]
ANY, NO = [{"type": "insecureAcceptAnything"}], [{"type": "reject"}]
CONFIG = "/etc/containerd/config.toml"
MIRROR = "mirror.gcr.io/library/busybox"
BAD: list[str] = []


def run(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run([shutil.which(args[0]) or args[0], *args[1:]], input=stdin, capture_output=True, text=True,
                          timeout=300, check=False)  # fmt: skip
    if check and done.returncode:
        raise SystemExit(f"::error title=posture runtime setup::{' '.join(args)[:200]}: {done.stderr[-800:]}")
    return done.stdout if check else f"{done.returncode} {done.stdout}{done.stderr}"


def expect(title: str, ok: bool, detail: object) -> None:
    if not ok:
        BAD.append(title)
    print(
        f"::{'notice' if ok else 'error'} title=posture runtime {title}::{'ok' if ok else 'FAIL'} {str(detail)[:900]}"
    )


def answers(address: str) -> bool:
    """Whether a containerd lists its containers to anybody who asks at a TCP address, as the kubelet does."""
    done = subprocess.run(
        [shutil.which("curl") or "curl", "-s", "--max-time", "5", "--http2-prior-knowledge", "-D", "-", "-o",
         "/dev/null",
         "-H", "content-type: application/grpc", "-H", "te: trailers", "--data-binary", "@-",
         f"http://{address}/runtime.v1.RuntimeService/ListContainers"],
        input=bytes(5), capture_output=True, timeout=60, check=False,
    )  # fmt: skip
    return re.search(rb"^grpc-status: 0\r?$", done.stdout, re.MULTILINE | re.IGNORECASE) is not None


def said(r: Obj) -> tuple[set[str], set[str]]:
    return ({f["acceptAs"].partition("@")[0] for f in r["findings"]},
            {u["acceptAs"].partition("@")[0] for u in r["notDetermined"]})  # fmt: skip


def kind() -> None:
    node = run("kubectl", "get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
    address = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", node).strip()

    def on(script: str, stdin: str | None = None, check: bool = True) -> str:
        return run("docker", "exec", *(["-i"] if stdin else []), node, "sh", "-c", script, stdin=stdin, check=check)

    def ask() -> Obj:
        dump, info = (
            on("containerd config dump 2>/tmp/kn || (tail -5 /tmp/kn >&2; exit 1)"),
            on("crictl info 2>/dev/null"),
        )
        path = re.search(r"""^ *config_path = ['"](/[^'"]*)""", dump, re.MULTILINE)
        hosts = [{d: on(f"cat {root}/{d}/hosts.toml") for d in on(f"cd {root} 2>/dev/null && ls || true").split()}
                 for root in (path[1].split(":") if path else [])]  # fmt: skip
        return node_runtime.report(node_runtime.Sources(("dump", dump), ("info", info), hosts=hosts))

    def pod(name: str) -> str:
        """Whether an ordinary pod may make a cgroup."""
        spec = {"restartPolicy": "Never", "containers": [{"name": "c", "image": f"{MIRROR}:1.36", "command": [
            "sh", "-c", "mkdir /sys/fs/cgroup/kn && echo made || echo refused"]}]}  # fmt: skip
        held = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}
        run("kubectl", "apply", "-f", "-", stdin=json.dumps(held))
        for _ in range(90):
            if run("kubectl", "get", "pod", name, "-o", "jsonpath={.status.phase}") in ("Succeeded", "Failed"):
                return run("kubectl", "logs", name).split()[-1]
            time.sleep(1)
        return "never ran"

    first = ask()
    found, open_ = said(first)
    version = on("containerd --version").split()[2]
    print(on(f"cat {CONFIG}"), [f["detail"] for f in first["findings"]])
    expect(
        "as kind made it",
        "containerd:running" not in found and open_ <= {"containerd:base:runc", "containerd:base:test-handler"},
        f"{version}: {found} {open_} {first['notes']}",
    )
    expect("a pod's cgroups", pod("before") == "refused" and "containerd:cgroups:runc" not in found, "refused")
    before = on(f"cat {CONFIG}")
    on("mkdir -p /etc/containerd/kn /etc/containerd/certs.d/q.example_5000_")
    on("cat > /etc/containerd/certs.d/q.example_5000_/hosts.toml", 'server = "http://q.example:5000"\n')
    two = 'plugins."io.containerd.cri.v1.runtime"' in on("containerd config dump 2>/dev/null").replace("'", '"')
    # kind writes its file in the second form, and an import may not be in a later one.
    more = '[grpc]\ntcp_address = "0.0.0.0:2375"\n[plugins."io.containerd.grpc.v1.cri"]\ndisable_tcp_service = false\n'
    more += '[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]\n'
    more += "cgroup_writable = true\n" if two else ""
    more += '[plugins."io.containerd.grpc.v1.cri".registry]\nconfig_path = "/etc/containerd/certs.d"\n'
    on("cat > /etc/containerd/kn/more.toml", f"version = 2\n{more}")
    on(f"cat > {CONFIG}", f'imports = ["/etc/containerd/kn/*.toml"]\n{before}')
    found, open_ = said(ask())
    want = {"containerd:tcp", "containerd:http:q.example:5000"} | ({"containerd:cgroups:runc"} if two else set())
    started = {"containerd:running"} if two else set()  # the TCP address is not in what crictl shows
    expect(
        "changed and not started",
        want | started <= found and not answers(f"{address}:2375"),
        f"{version}: {found} {open_}",
    )
    on("systemctl restart containerd")
    time.sleep(10)
    found, open_ = said(ask())
    expect(
        "changed and started",
        want <= found and "containerd:running" not in found and answers(f"{address}:2375"),
        f"{found} {open_}",
    )
    if two:
        expect("a pod that may write to its cgroups", (got := pod("after")) == "made", got)


def releases() -> None:
    """Needs root: each containerd runs for a moment with files and a socket of its own."""
    held_here = sorted(Path(sys.argv[2]).glob("*/bin/containerd"))
    expect("there are releases to ask", len(held_here) > 2, held_here)
    for at in held_here:
        version = tuple(int(x) for x in run(str(at), "--version").split()[2].lstrip("v").split(".")[:2])
        cri, tcp = '[plugins."io.containerd.grpc.v1.cri"]\n', '[grpc]\ntcp_address = "127.0.0.1:23750"\n'
        table = (
            '[plugins."io.containerd.grpc.v1.cri".containerd.default_runtime]\nruntime_type = "io.containerd.runc.v2"'
        )
        cases = {
            "as it comes": ("", set()),
            "a TCP address": (tcp, set()),
            "that serves": (f"{tcp}{cri}disable_tcp_service = false\n", {"containerd:tcp"}),
            "with a CA alone": (f'{tcp}tcp_tls_ca = "/etc/ssl/certs/ca-certificates.crt"\n{cri}disable_tcp_service = '
                                "false\n", {"containerd:tcp"}),
        }  # fmt: skip
        if version < (2, 0):
            cases["a handler with little written"] = (
                f"{table}\n".replace("default_runtime", "runtimes.runc"), set())  # fmt: skip
            cases["the older table of a handler"] = (
                f'{table}\npod_annotations = ["*"]\n',
                {"containerd:annotations:default"},
            )
        for name, (extra, want) in cases.items():
            with tempfile.TemporaryDirectory() as held:
                conf, sock = Path(held) / "c.toml", f"{held}/c.sock"
                grpc = extra.replace("[grpc]", f'[grpc]\naddress = "{sock}"') if "[grpc]" in extra else (
                    f'{extra}[grpc]\naddress = "{sock}"\n')  # fmt: skip
                conf.write_text(f'version = 2\nroot = "{held}/root"\nstate = "{held}/state"\n{grpc}')
                dump = run(str(at), "--config", str(conf), "config", "dump")
                with subprocess.Popen([str(at), "--config", str(conf)], stderr=subprocess.DEVNULL) as daemon:
                    info = ""
                    for _ in range(30):
                        time.sleep(1)
                        info = run(str(Path(sys.argv[2]) / "crictl"), "--runtime-endpoint", f"unix://{sock}", "info",
                                   check=False)  # fmt: skip
                        if info.startswith("0 "):
                            break
                    open_to_all = answers("127.0.0.1:23750")
                    daemon.terminate()
                info = info[2 : info.rfind("}") + 1]
                run("umount", "-R", held, check=False)
            hosts: list[dict[str, str | None]] = [{}, {}] if "certs.d:" in dump else []
            r = node_runtime.report(node_runtime.Sources(("dump", dump), ("info", info), hosts=hosts))
            found, open_ = said(r)
            left = {"containerd:dump-of-2.0"} if version == (2, 0) else set()
            expect(
                f"containerd {'.'.join(map(str, version))}, {name}",
                found == want and open_ == left and open_to_all == ("containerd:tcp" in want),
                f"{found} {open_}; answers on TCP: {open_to_all}",
            )


def crio() -> None:
    def ask() -> Obj:
        text = run("sudo", "crio", "status", "config")
        conf = Path("/etc/containers/registries.conf")
        registries = [("registries.conf", conf.read_text() if conf.exists() else "")]
        at = tomllib.loads(text)["crio"]["image"]["signature_policy"] or "/etc/containers/policy.json"
        policy = (at, run("sudo", "cat", at))
        return node_runtime.report(node_runtime.Sources(crio=("crio", text), registries=registries, policy=policy))

    r = ask()
    found, open_ = said(r)
    expect(
        "CRI-O as it comes",
        not found and not open_,
        f"{run('crio', '--version').split()[2]}: {found} {open_} {r['notes']}",
    )
    more = (
        '[crio.runtime]\ndefault_capabilities = ["CHOWN", "SYS_ADMIN", "NET_RAW"]\nadditional_devices = ["/dev/null"]\n'
        'add_inheritable_capabilities = true\n[crio.image]\ninsecure_registries = ["r.example:5000"]\n'
    )
    run("sudo", "tee", "/etc/crio/crio.conf.d/99-kn.conf", stdin=more)
    expect("changed and not started", not said(ask())[0], said(ask())[0])
    run("sudo", "systemctl", "restart", "crio")
    time.sleep(5)
    want = {"crio:capabilities", "crio:devices", "crio:inheritable", "crio:unchecked:r.example:5000"}
    found, open_ = said(ask())
    expect("changed and started", found == want and not open_, f"{found} {open_}")


def policy() -> None:
    """What the command calls accepted, against whether skopeo copies the image."""
    tag = f"{MIRROR}:1.36"
    digest = json.loads(run("skopeo", "inspect", f"docker://{tag}"))["Digest"]
    signed = [{"type": "sigstoreSigned", "keyPath": "/nowhere.pub"}]
    cases: dict[str, tuple[str, Any, Obj]] = {
        "default": (tag, ANY, {}), "default refuses": (tag, NO, {}), "every registry": (tag, NO, {"": ANY}),
        "host": (tag, NO, {"mirror.gcr.io": ANY}), "another host": (tag, NO, {"gcr.io": ANY}),
        "wildcard": (tag, NO, {"*.gcr.io": ANY}), "wide wildcard": (tag, NO, {"*.io": ANY}),
        "host before wildcard": (tag, NO, {"*.gcr.io": ANY, "mirror.gcr.io": NO}),
        "namespace": (tag, ANY, {"mirror.gcr.io/library": NO}), "part of a name": (tag, ANY, {"mirror.gcr.io/lib": NO}),
        "repository before namespace": (tag, ANY, {"mirror.gcr.io/library": NO, MIRROR: ANY}),
        "tag before repository": (tag, ANY, {MIRROR: NO, tag: ANY}), "another tag": (tag, NO, {f"{MIRROR}:1.35": ANY}),
        "digest": (f"{MIRROR}@{digest}", NO, {f"{MIRROR}@{digest}": ANY}),
        "a tag's rule for a digest": (f"{MIRROR}@{digest}", NO, {tag: ANY}),
        "both hold": (tag, ANY + NO, {}), "signed": (tag, signed, {}), "signed and any": (tag, ANY + signed, {}),
    }  # fmt: skip
    for name, (image, default, docker) in cases.items():
        text = json.dumps({"default": default, "transports": {"docker": docker}})
        with tempfile.TemporaryDirectory() as held:
            path = Path(held) / "policy.json"
            path.write_text(text)
            out = run("skopeo", "--policy", str(path), "copy", f"docker://{image}", f"dir:{held}/out", check=False)
        copied = out.startswith("0 ")
        if not copied and not any(w in out.lower() for w in ("policy", "signature", "rejected", "nowhere.pub")):
            raise SystemExit(f"::error title=posture runtime setup::{name}: {out[-600:]}")
        r = node_runtime.report(node_runtime.Sources(policy=("policy.json", text), images=[image]))
        says = f"policy:unsigned:{image}" in {f["acceptAs"] for f in r["findings"]}
        expect(f"policy, {name}", says == copied, f"says unsigned is taken: {says}; skopeo copied it: {copied}")


if __name__ == "__main__":
    {"kind": kind, "releases": releases, "crio": crio, "policy": policy}[sys.argv[1]]()
    sys.exit(1 if BAD else 0)
