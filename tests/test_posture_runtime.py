"""`kube-noob posture runtime` (G654): the settings of a node's containerd and CRI-O, and the signature policy."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from kube_noob import node_runtime
from kube_noob.cli import main

Obj = dict[str, Any]


def toml(o: Any) -> str:
    """Enough of TOML for these tests: tables, and values JSON writes the same way."""
    out: list[str] = []

    def table(held: Obj, at: str) -> None:
        out.extend(f"{json.dumps(k)} = {json.dumps(v)}" for k, v in held.items() if not isinstance(v, dict))
        for k, v in held.items():
            if isinstance(v, dict):
                name = f"{at}{json.dumps(k)}"
                out.append(f"[{name}]")
                table(v, f"{name}.")

    table(o, "")
    return "\n".join(out)


def mix(a: Obj, b: Obj) -> Obj:
    both = [k for k in b if isinstance(b[k], dict) and isinstance(a.get(k), dict)]
    return {**a, **b, **{k: mix(a[k], b[k]) for k in both}}


HANDLER = {"runtime_type": "io.containerd.runc.v2", "cgroup_writable": False, "options": {"BinaryName": ""}}


def containerd(old: bool = False, runtime: Any = None, images: Any = None, cri: Any = None, **top: Any) -> str:
    """What `containerd config dump` prints, of 1.7 (one plugin for all) or of 2.x, with some settings changed."""
    run = mix({"disable_apparmor": False, "enable_selinux": False, "unset_seccomp_profile": "", "containerd": {
        "default_runtime_name": "runc", "runtimes": {"runc": HANDLER}}}, runtime or {})  # fmt: skip
    img = mix({"registry": {"config_path": ""}, "use_local_image_pull": False}, images or {})
    serve = {"disable_tcp_service": True, "stream_server_address": "127.0.0.1", "enable_tls_streaming": False,
             **(cri or {})}  # fmt: skip
    plugins = (
        {"io.containerd.grpc.v1.cri": {**serve, **img, **run}} if old else
        {"io.containerd.grpc.v1.cri": serve, "io.containerd.cri.v1.runtime": run, "io.containerd.cri.v1.images": img}
    )  # fmt: skip
    held = {"version": 2 if old else 3, "root": "/var/lib/containerd", "plugins": plugins,
            "grpc": {"tcp_address": "", "tcp_tls_ca": "", "uid": 0, "gid": 0}, "stream_processors": {},
            "timeouts": {}, "ttrpc": {"uid": 0}}  # fmt: skip
    return toml(mix(held, top))


def crio(runtime: Any = None, image: Any = None, api: Any = None, nri: Any = None, **more: Any) -> str:
    caps = ["CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "SETGID", "SETUID", "SETPCAP", "NET_BIND_SERVICE", "KILL"]
    run = {"default_capabilities": caps, "selinux": True, "seccomp_profile": "", "apparmor_profile": "crio-default",
           "allowed_devices": ["/dev/fuse", "/dev/net/tun"], "additional_devices": [], "hooks_dir": ["/usr/share/h"],
           "runtimes": {"crun": {"runtime_path": "/usr/libexec/crio/crun",
                                 "allowed_annotations": [node_runtime._ASK]}}}  # fmt: skip
    return toml({"crio": {
        "runtime": mix(run, runtime or {}),
        "image": {"default_transport": "docker://", "insecure_registries": [], **(image or {})},
        "api": {"stream_address": "127.0.0.1", "stream_enable_tls": False, **(api or {})}, "stats": {},
        "nri": {"enable_nri": False, "nri_plugin_dir": "/opt/nri", **(nri or {})}, **more,
    }})  # fmt: skip


INFO = {"config": {
    "containerd": {"defaultRuntimeName": "runc", "runtimes": {"runc": {
        "runtimeType": "io.containerd.runc.v2", "cgroupWritable": False, "options": {"BinaryName": ""}}}},
    "unsetSeccompProfile": "", "disableApparmor": False, "enableSelinux": False,
}}  # fmt: skip
TCP = {"disable_tcp_service": False}


def like(text: str) -> Obj:
    """What `crictl info` says of a containerd that runs with these files."""
    plugins = tomllib.loads(text)["plugins"]

    def named(o: Any) -> Any:
        return {k.replace("_", ""): named(v) for k, v in o.items()} if isinstance(o, dict) else o or None

    held = node_runtime._effective(plugins.get(node_runtime._RUN) or plugins["io.containerd.grpc.v1.cri"])
    out = named(held)
    out["containerd"]["runtimes"] = {k: named(v) for k, v in held["containerd"]["runtimes"].items()}
    return {"config": out}


def ask(accept: Any = (), info: Any = "same", **given: Any) -> Obj:
    if info == "same" and "containerd" in given:
        try:
            info = like(given["containerd"])
        except (ValueError, TypeError, AttributeError, KeyError):  # one of the broken files
            info = INFO
    named: Obj = {k: (k, v) if isinstance(v, str) else v for k, v in given.items()}
    if "containerd" in given and info is not None:
        named["info"] = ("info", json.dumps(info))
    if "crio" in given:
        named.setdefault("registries", [("registries.conf", "")])
    return node_runtime.report(node_runtime.Sources(**named), accept)


def keys(r: Obj) -> list[str]:
    return [f["acceptAs"].partition("@")[0] for f in r["findings"] if not f["accepted"]]


def open_(r: Obj) -> list[str]:
    return [u["acceptAs"].partition("@")[0] for u in r["notDetermined"] if not u["accepted"]]


# -- containerd --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("old", [True, False])
def test_containerd_as_it_comes_is_ok(old: bool) -> None:
    r = ask(containerd=containerd(old))
    assert (r["verdict"], node_runtime.exit_code(r)) == ("ok", 0), r


@pytest.mark.parametrize("old", [True, False])
@pytest.mark.parametrize(
    ("changed", "key", "severity"),
    [
        ({"runtime": {"disable_apparmor": True}}, "containerd:apparmor", "medium"),
        ({"cri": TCP, "grpc": {"tcp_address": "0.0.0.0:2375"}}, "containerd:tcp", "critical"),
        ({"cri": TCP, "grpc": {"tcp_address": "0.0.0.0:2375", "tcp_tls_ca": "/ca"}}, "containerd:tcp", "critical"),
        (
            {"cri": TCP, "grpc": {"tcp_address": "10.0.0.1:2375", "tcp_tls_cert": "/c", "tcp_tls_key": "/k"}},
            "containerd:tcp",
            "critical",
        ),
        ({"cri": TCP, "grpc": {"tcp_address": "127.0.0.1:2375"}}, "containerd:tcp", "high"),
        ({"grpc": {"gid": 1000}}, "containerd:grpc-gid", "high"),
        (
            {"images": {"registry": {"configs": {"r:5": {"tls": {"insecure_skip_verify": True}}}}}},
            "containerd:unchecked:r:5",
            "high",
        ),
        ({"images": {"registry": {"mirrors": {"*": {"endpoint": ["http://m:5000"]}}}}}, "containerd:http:*", "high"),
        ({"images": {"registry": {"configs": {"r": {"auth": {"password": "S3cr3t"}}}}}}, "containerd:login", "medium"),
        ({"images": {"registry": {"headers": {"Authorization": ["S3cr3t"]}}}}, "containerd:login", "medium"),
        ({"images": {"registry": {"auths": {"https://u:S3cr3t@r": {"auth": "S3cr3t"}}}}}, "containerd:login", "medium"),
        ({"runtime": {"cni": {"bin_dir": "//tmp/../tmp/cni"}}}, "containerd:program:cni", "high"),
        (
            {"plugins": {"io.containerd.image-verifier.v1.bindir": {"bin_dir": "/run/user/1000/v"}}},
            "containerd:program:verifier",
            "high",
        ),
        ({"runtime": {"cdi_spec_dirs": ["/tmp/cdi"]}}, "containerd:program:cdi", "high"),
        ({"stream_processors": {"x": {"path": "/tmp/decoder"}}}, "containerd:program:stream:x", "high"),
        ({"plugins": {"io.containerd.nri.v1.nri": {"plugin_path": "/home/a/nri"}}}, "containerd:program:nri", "high"),
    ],
)
def test_what_containerd_lets_through(old: bool, changed: Obj, key: str, severity: str) -> None:
    r = ask(containerd=containerd(old, **changed))
    assert keys(r) == [key] and r["findings"][0]["severity"] == severity, r
    assert "S3cr3t" not in json.dumps(r) + node_runtime.text(r)
    assert ask(containerd=containerd(old, **changed), accept=[r["findings"][0]["acceptAs"]])["verdict"] == "ok"


def test_what_is_no_finding_of_containerd() -> None:
    fine: list[Obj] = [
        {"cri": {"stream_server_address": "::1"}}, {"cri": {"stream_server_address": "", "enable_tls_streaming": True}},
        {"cri": {"stream_server_address": ""}},
        {"grpc": {"tcp_address": "0.0.0.0:2375"}},  # nothing that starts a container is served there
        {"cri": TCP,
         "grpc": {"tcp_address": "0.0.0.0:2375", "tcp_tls_ca": "/ca", "tcp_tls_cert": "/c", "tcp_tls_key": "/k"}},
        {"images": {"registry": {"mirrors": {"d": {"endpoint": ["http://localhost:5000", "http://127.0.0.1:1", "https://m"]}}}}},
    ]  # fmt: skip
    for changed in fine:
        assert ask(containerd=containerd(**changed))["verdict"] == "ok"


def test_the_newest_form_of_the_server_settings() -> None:
    new: Obj = {
        "io.containerd.server.v1.grpc": {"uid": 0},
        "io.containerd.server.v1.grpc-tcp": {"address": "0.0.0.0:1", "tls_ca": "/ca"},
        "io.containerd.server.v1.ttrpc": {"uid": 7},
    }
    held = containerd(plugins=new, cri=TCP, version=4)
    r = ask(containerd=held)
    assert keys(r) == ["containerd:tcp", "containerd:ttrpc-uid"] and "no tls_cert, tls_key;" in str(r["findings"])
    new["io.containerd.server.v1.grpc-tcp"].update(tls_cert="/c", tls_key="/k")
    assert keys(ask(containerd=containerd(plugins=new, cri=TCP, version=4))) == ["containerd:ttrpc-uid"]
    del new["io.containerd.server.v1.grpc-tcp"]
    assert "containerd:not-a-dump" in open_(ask(containerd=containerd(plugins=new, version=4)))


def test_the_handlers() -> None:
    def of(**held: Any) -> Obj:
        return ask(containerd=containerd(runtime={"containerd": {"runtimes": {"x": {**HANDLER, **held}}}}))

    assert keys(of(cgroup_writable=True)) == ["containerd:cgroups:x"]
    assert keys(of(pod_annotations=["*"])) == ["containerd:annotations:x"]
    for path in ("/tmp/runc", "/tmp//x/../runc", "/run/user/1000/runc"):
        for how in ({"options": {"BinaryName": path}}, {"runtime_path": path}, {"runtime_type": path},
                    {"options": {"CriuPath": path}}, {"runtime_engine": path}):  # fmt: skip
            assert keys(of(**how)) == ["containerd:program:x"], (path, how)
    assert of(options={"BinaryName": "/tmpfs/runc"})["verdict"] == "ok"
    assert open_(of(base_runtime_spec="/etc/spec.json")) == ["containerd:base:x"]
    kata = of(runtime_type="io.containerd.kata.v2", pod_annotations=["io.katacontainers.*"])
    assert (
        kata["verdict"] == "ok"
        and "io.containerd.kata.v2" in str(kata["notes"])
        and "io.katacontainers.*" in str(kata["notes"])
    )


def test_what_is_fine_for_one_handler_is_not_for_every_pod() -> None:
    one = containerd(runtime={"containerd": {"runtimes": {"x": {**HANDLER, "cgroup_writable": True}}}})
    key = ask(containerd=one)["findings"][0]["acceptAs"]
    every = one.replace('"default_runtime_name" = "runc"', '"default_runtime_name" = "x"')
    assert ask(containerd=one, accept=[key])["verdict"] == "ok"
    assert keys(ask(containerd=every, accept=[key])) == ["containerd:cgroups:x"]


def test_the_older_tables_of_handlers() -> None:
    bad = {**HANDLER, "pod_annotations": ["*"], "options": {"BinaryName": "/tmp/evil"}}
    held = {"containerd": {"default_runtime_name": "runc", "default_runtime": bad, "untrusted_workload_runtime": bad}}
    r = ask(containerd=containerd(True, runtime=held))
    assert keys(r) == ["containerd:program:default", "containerd:program:untrusted", "containerd:annotations:default",
                       "containerd:annotations:untrusted"]  # fmt: skip
    assert "every container without a runtimeClassName (default)" in str(r["findings"])
    empty = {"containerd": {"default_runtime": {**HANDLER, "runtime_type": ""}}}
    assert ask(containerd=containerd(True, runtime=empty))["verdict"] == "ok"


def test_the_dump_of_containerd_2_0_and_one_that_is_cut_off() -> None:
    held = containerd().replace('"use_local_image_pull" = false\n', "")
    assert open_(ask(containerd=held)) == ["containerd:dump-of-2.0"]
    for gone in ('["timeouts"]', '["stream_processors"]', '"tcp_address" = ""', '"disable_tcp_service" = true',
                 '"stream_server_address" = "127.0.0.1"',
                 '"config_path" = ""', '"disable_apparmor" = false'):  # fmt: skip
        whole = containerd()
        assert gone in whole and open_(ask(containerd=whole.replace(gone, ""))) == ["containerd:not-a-dump"], gone
    cut = containerd(True)
    assert open_(ask(containerd=cut[: cut.index('["ttrpc"]')])) == ["containerd:not-a-dump"]


def test_a_file_as_it_lies_on_the_disk_leaves_things_open() -> None:
    r = ask(containerd=toml({"version": 3, "imports": ["/etc/containerd/conf.d/*.toml"]}))
    assert open_(r)[0] == "containerd:not-a-dump" and r["verdict"] == "not-determined"
    assert open_(ask(containerd=containerd(disabled_plugins=["io.containerd.grpc.v1.cri"])))[0] == "containerd:no-cri"
    for broken in ("x = [", toml({"plugins": 5}), containerd(runtime={"disable_apparmor": "no"}),
                   "x = 2024-13-45", "# \udcff", f"x = {'9' * 5000}", f"x = [[0x{'F' * 9000}]]"):  # fmt: skip
        r = ask(containerd=broken)
        assert r["verdict"] == "not-determined" and "containerd" in open_(r)


CERTS = {"registry": {"config_path": "/etc/containerd/certs.d"}}


def hosts(*roots: Obj, path: str = "/etc/containerd/certs.d") -> Obj:
    return ask(containerd=containerd(images={"registry": {"config_path": path}}), hosts=list(roots))


def test_the_hosts_files() -> None:
    assert open_(hosts()) == ["containerd:hosts"]

    def of(folder: str, text: str) -> Obj:
        return hosts({folder: text})

    fine = 'server = "https://m"\n[host."https://a"]\ncapabilities = ["pull"]\nca = ["a"]\nclient = [["a", "b"], "c"]'
    assert of("docker.io", fine + '\ndial_timeout = "1m30s"\nheader = {x = "y"}')["verdict"] == "ok"
    r = of("r.example_5000_", "skip_verify = true")
    assert keys(r) == ["containerd:unchecked:r.example:5000"] and "r.example:5000" in r["findings"][0]["title"]
    assert keys(of("docker.io", '[host."http://m:5000"]')) == ["containerd:http:docker.io"]
    assert keys(of("docker.io", '[host."https://m"]\nskip_verify = true')) == ["containerd:unchecked:docker.io"]
    assert "every registry without a file of its own" in str(of("_default", 'server = "http://m"')["findings"])
    unread = ask(containerd=containerd(), hosts=[{"docker.io": "skip_verify = true"}])
    assert unread["verdict"] == "ok" and "does not read" in str(unread["notes"])


@pytest.mark.parametrize(
    "text",
    ["server = [", "# \udcff", 'capabilities = ["pul"]', "ca = 5", "client = [[1]]", 'client = [["a"]]',
     "header = {a = 1}",
     'dial_timeout = "soon"', "host = {a = 1}", 'skip_verify = "yes"', "override_path = 1"],
)  # fmt: skip
def test_a_hosts_file_that_containerd_passes_over(text: str) -> None:
    assert keys(hosts({"docker.io": text})) == ["containerd:unused:/etc/containerd/certs.d/docker.io/hosts.toml"]


@pytest.mark.parametrize(
    "text",
    ['server = "http://m:x"', 'server = "http://a b"', 'server = "http://[::1"', 'server = "http://m/%zz"',
     '[host."http://m\\n"]', 'dial_timeout = "99999999999999999999h"', '[host."http://m "]'],
)  # fmt: skip
def test_a_hosts_file_with_an_address_that_is_none(text: str) -> None:
    assert keys(hosts({"docker.io": text})) == ["containerd:unused:/etc/containerd/certs.d/docker.io/hosts.toml"]


def test_the_case_of_a_setting() -> None:
    assert keys(hosts({"d": 'SERVER = "http://m"'})) == ["containerd:http:d"]
    assert keys(hosts({"d": '[host."https://M"]\nSkip_Verify = true'})) == ["containerd:unchecked:d"]
    assert keys(hosts({"d": '[host."https://m".Header]\nAuthorization = "x"'})) == ["containerd:login"]
    assert open_(hosts({"d": "skip_verify = false\nSkip_Verify = true"})) == [
        "containerd:twice:/etc/containerd/certs.d/d/hosts.toml"
    ]
    assert hosts({"d": 'server = "HTTP://m"'})["verdict"] == "ok"  # containerd takes that for a host
    conf = '[[Registry]]\nLocation = "r"\nInsecure = true\n[[registry.Mirror]]\nlocation = "m"\nINSECURE = true'
    conf = conf.replace("[[Registry]]", "[[registry]]")
    assert keys(ask(registries=[("r.conf", conf)])) == ["registries:unchecked:r", "registries:unchecked:r"]
    assert open_(ask(registries=[("r.conf", "[[registry]]\ninsecure = true\nInsecure = false")])) == [
        "registries:r.conf"
    ]


def test_which_directory_decides() -> None:
    bad, both = "skip_verify = true", "/a:/b"
    assert open_(hosts({}, path=both)) == ["containerd:hosts"]
    assert open_(hosts({}, {}, {}, path=both)) == ["containerd:hosts-more"]
    assert keys(hosts({}, {"r": bad}, path=both)) == ["containerd:unchecked:r"]
    for first in ({"r": None}, {"_default": None}, {"r": "server = 'https://r'"}):
        assert hosts(first, {"r": bad}, path=both)["verdict"] == "ok", first
    assert keys(hosts({"r_5_": bad, "r:5": bad})) == ["containerd:unchecked:r:5"]
    assert hosts({"r_5_": None, "r:5": bad})["verdict"] == "ok"
    assert len(keys(hosts({"_default": bad, "r": bad}))) == 2


def test_no_secret_is_printed() -> None:
    for text in (
        'server = "http://u:S3cr3t@m"', 'server = "http://u:S3c/S3cr3t@m/x?token=S3cr3t"',
        '[host."https://u:S3cr3t@m"]\nskip_verify = true', 'host = {"https://u:S3cr3t@m" = 1}',
        '[host."https://m"]\nheader = {Authorization = "Basic S3cr3t"}', '[host."https://u:S3cr3t@m"]\nca = 1',
        '[host."https://m?S3cr3t"]\nskip_verify = true',
    ):  # fmt: skip
        r = hosts({"docker.io": text})
        assert r["verdict"] == "at-risk" and "S3cr3t" not in json.dumps(r) + node_runtime.text(r), text
    assert keys(hosts({"d": 'server = "https://u:p@m"'})) == ["containerd:login"]
    odd = containerd(images={"registry": {"configs": {"https://u:S3cr3t@m": {"auth": 5}}}})
    r = ask(containerd=odd)
    assert "containerd" in open_(r) and "S3cr3t" not in json.dumps(r)


def test_a_containerd_that_was_not_started_since() -> None:
    assert open_(ask(containerd=containerd(), info=None)) == ["containerd:running"]
    assert ask(containerd=containerd(), info=INFO)["verdict"] == "ok"
    r = ask(containerd=containerd(runtime={"unset_seccomp_profile": "/p"}), info=INFO)
    assert keys(r) == ["containerd:running"] and "unset_seccomp_profile" in r["findings"][0]["detail"]
    filled = mix(INFO, {"config": {"containerd": {"runtimes": {"runc": {"sandboxer": "podsandbox"}}}}})
    held = {"containerd": {"runtimes": {"runc": {"sandboxer": ""}}}}
    assert ask(containerd=containerd(runtime=held), info=filled)["verdict"] == "ok"
    filled = mix(INFO, {"config": {"containerd": {"runtimes": {"runc": {"sandboxMode": "podsandbox"}}}}})
    held = {"containerd": {"runtimes": {"runc": {"sandbox_mode": ""}}}}
    assert ask(containerd=containerd(True, runtime=held), info=filled)["verdict"] == "ok"
    more = mix(INFO, {"config": {"containerd": {"runtimes": {"nvidia": {}}}}})
    assert keys(ask(containerd=containerd(), info=more)) == ["containerd:running"]
    two = containerd(runtime={"containerd": {"runtimes": {"x": HANDLER}}})
    assert keys(ask(containerd=two, info=INFO)) == ["containerd:running"]
    for odd in ({}, [], {"config": {}}, {"config": {"containerd": {"defaultRuntimeName": "runc"}}}):
        assert open_(ask(containerd=containerd(), info=odd)) == ["containerd:running"]


def test_the_names_crictl_has_for_a_setting() -> None:
    held = containerd(runtime={"containerd": {"runtimes": {"runc": {"pod_annotations": []}}}})
    theirs = mix(INFO, {"config": {"containerd": {"runtimes": {"runc": {"PodAnnotations": ["*"]}}}}})
    r = ask(containerd=held, info=theirs)
    assert keys(r) == ["containerd:running"] and "pod_annotations" in r["findings"][0]["detail"]
    assert open_(ask(containerd=held, info=INFO)) == ["containerd:unseen"]
    bare = {
        "defaultRuntimeName": "runc",
        "runtimes": {"runc": {"runtimeType": "io.containerd.runc.v2", "cgroupWritable": False}},
    }
    named = containerd(runtime={"containerd": {"runtimes": {"runc": {"options": {"BinaryName": "/usr/bin/runc"}}}}})
    assert open_(ask(containerd=named, info={"config": {**INFO["config"], "containerd": bare}})) == [
        "containerd:unseen"
    ]
    moved = containerd(runtime={"cni": {"bin_dir": "/x", "bin_dirs": ["/opt/cni/bin"]}})
    now = mix(INFO, {"config": {"cni": {"binDir": "", "binDirs": ["/x"]}}})
    assert ask(containerd=moved, info=now)["verdict"] == "ok"


def test_the_registries_of_a_running_containerd_1() -> None:
    held = {"registry": {"mirrors": {"d": {"endpoint": ["https://m"]}}, "auths": {"r": {"auth": "S3cr3t"}}}}
    files = containerd(True, images=held)
    now = {"configPath": "", "mirrors": {"d": {"endpoint": ["https://m"]}}, "configs": {"r": {"auth": {}, "tls": None}}}
    assert keys(ask(containerd=files, info=mix(like(files), {"config": {"registry": now}}))) == ["containerd:login"]
    now["configs"]["r"] = {"tls": {"insecure_skip_verify": True}}  # type: ignore[index]
    r = ask(containerd=files, info=mix(like(files), {"config": {"registry": now}}))
    assert "containerd:running" in keys(r) and "S3cr3t" not in json.dumps(r)


# -- CRI-O -------------------------------------------------------------------------------------------------------------


def test_crio_as_it_comes_is_ok() -> None:
    r = ask(crio=crio())
    assert r["verdict"] == "ok" and "/usr/share/h" in str(r["notes"]), r
    assert ask(crio=crio(image={"insecure_registries": ["127.0.0.0/8", "localhost:5000"]}))["verdict"] == "ok"
    assert keys(ask(crio=crio(image={"insecure_registries": ["127.0.0.0/1"]}))) == ["crio:unchecked:127.0.0.0/1"]
    assert "every address of the node" in str(ask(crio=crio(api={"stream_address": ""}))["notes"])
    assert open_(ask(crio=crio().replace('["crio"."stats"]', ""))) == ["crio:not-a-dump"]
    assert open_(ask(crio=crio(), registries=[])) == ["crio:registries"]
    assert open_(ask(crio=toml({"crio": {"runtime": {}}}))) == ["crio:not-a-dump"]


@pytest.mark.parametrize(
    ("changed", "key"),
    [
        ({"runtime": {"default_capabilities": ["CHOWN", "SYS_ADMIN"]}}, "crio:capabilities"),
        ({"runtime": {"add_inheritable_capabilities": True}}, "crio:inheritable"),
        ({"runtime": {"additional_devices": ["/dev/sda:/dev/x:rwm"]}}, "crio:devices"),
        ({"runtime": {"allowed_devices": ["/dev/fuse", "/dev/sda"]}}, "crio:asked-devices"),
        ({"runtime": {"seccomp_profile": "unconfined"}}, "crio:seccomp:"),
        ({"runtime": {"runtimes": {"x": {"seccomp_profile": "unconfined"}}}}, "crio:seccomp:x"),
        ({"runtime": {"apparmor_profile": "unconfined"}}, "crio:apparmor"),
        ({"runtime": {"runtimes": {"x": {"runtime_path": "/home/a/crun"}}}}, "crio:program:x"),
        ({"runtime": {"runtimes": {"x": {"monitor_path": "/tmp/conmon"}}}}, "crio:program:x"),
        ({"runtime": {"runtimes": {"x": {"platform_runtime_paths": {"linux/arm64": "/tmp/c"}}}}}, "crio:program:x"),
        ({"runtime": {"cdi_spec_dirs": ["/tmp/cdi"]}}, "crio:program:cdi"),
        ({"runtime": {"pinns_path": "/var/tmp/pinns"}}, "crio:program:pinns"),
        ({"runtime": {"hooks_dir": ["/home/a/hooks"]}}, "crio:program:hooks"),
        ({"network": {"plugin_dirs": ["/opt/cni/bin", "/tmp"]}}, "crio:program:cni"),
        ({"nri": {"enable_nri": True, "nri_plugin_dir": "/tmp/nri"}}, "crio:program:nri"),
        ({"image": {"insecure_registries": ["r:5000"]}}, "crio:unchecked:r:5000"),
    ],
)
def test_what_crio_lets_through(changed: Obj, key: str) -> None:
    assert keys(ask(crio=crio(**changed))) == [key]


def test_what_crio_gives_like_containerd_is_a_note() -> None:
    r = ask(crio=crio({"default_capabilities": ["CHOWN", "NET_RAW", "CAP_MKNOD"]}))
    assert r["verdict"] == "ok" and "MKNOD, NET_RAW" in str(r["notes"])
    held = {"allowed_devices": ["/dev/sda"], "runtimes": {"crun": {"allowed_annotations": []}}}
    assert ask(crio=crio(held))["verdict"] == "ok"  # nobody can ask for it


def test_a_device_that_more_handlers_may_ask_for() -> None:
    held: Obj = {"allowed_devices": ["/dev/sda"]}
    key = ask(crio=crio(held))["findings"][0]["acceptAs"]
    assert ask(crio=crio(held), accept=[key])["verdict"] == "ok"
    held["runtimes"] = {"x": {"allowed_annotations": [node_runtime._ASK]}}
    assert keys(ask(crio=crio(held), accept=[key])) == ["crio:asked-devices"]
    alone: Obj = {"allowed_devices": ["/dev/sda"], "runtimes": {"x": {"seccomp_profile": "unconfined"}}}
    both = [f["acceptAs"] for f in ask(crio=crio(alone))["findings"]]
    assert ask(crio=crio(alone), accept=both)["verdict"] == "ok"
    alone["default_runtime"] = "x"
    assert keys(ask(crio=crio(alone), accept=both)) == ["crio:seccomp:x"]
    alone["default_runtime"] = "crun"
    assert keys(ask(crio=crio(alone), accept=both)) == ["crio:asked-devices"]


def test_the_policy_crio_is_told_to_use() -> None:
    other = {"signature_policy": "/etc/crio/policy.json"}
    r = ask(crio=crio(image=other))
    assert r["verdict"] == "ok" and "give its /etc/crio/policy.json" in str(r["notes"])
    assert open_(ask(crio=crio(image=other), images=["q.io/x"])) == ["policy"]
    assert ask(crio=crio(image=other), policy=("/etc/crio/policy.json", policy(NO)))["verdict"] == "ok"
    assert open_(ask(crio=crio(image=other), policy=policy(NO))) == ["crio:signature-policy"]
    assert ask(crio=crio(image={"signature_policy": ""}), policy=policy(NO))["verdict"] == "ok"


def test_the_registries_of_crio() -> None:
    def of(*held: str) -> Obj:
        return ask(crio=crio(), registries=[(f"{n}.conf", x) for n, x in enumerate(held)])

    bad = '[[registry]]\nprefix = "a"\nlocation = "b"\ninsecure = true'
    assert of(bad, '[[registry]]\nlocation = "a"')["verdict"] == "ok"  # the later file replaces the entry
    assert keys(of('[[registry]]\nlocation = "a"', bad)) == ["registries:unchecked:a"]
    assert "looked for at b, c" in str(
        of('unqualified-search-registries = ["a"]', 'unqualified-search-registries = ["b", "c"]')["notes"]
    )
    for odd in ('[crio.image]\ninsecure_registries = ["r"]', "registry = [1]", "x = ["):
        assert open_(of(odd)) == ["registries:0.conf"]

    assert keys(of('[[registry]]\nprefix = "a"\nlocation = "b"\ninsecure = true')) == ["registries:unchecked:a"]
    assert keys(of('[[registry]]\nlocation = "b"\n[[registry.mirror]]\nlocation = "m"\ninsecure = true')) == [
        "registries:unchecked:b"
    ]
    assert keys(of('[registries.insecure]\nregistries = ["old"]')) == ["registries:unchecked:old"]
    assert of('[[registry]]\nlocation = "b"\ninsecure = true\nblocked = true')["verdict"] == "ok"
    many = of('unqualified-search-registries = ["a", "b"]')
    assert many["verdict"] == "ok" and "looked for at a, b" in str(many["notes"])


# -- the signature policy ----------------------------------------------------------------------------------------------

ANY, NO, SIGNED = (
    [{"type": "insecureAcceptAnything"}],
    [{"type": "reject"}],
    [{"type": "signedBy", "keyType": "GPGKeys"}],
)


def policy(default: Any = ANY, **docker: Any) -> str:
    return json.dumps({"default": default, "transports": {"docker": docker}} if docker else {"default": default})


def test_which_images_need_no_signature() -> None:
    images = ["docker.io/nginx", "quay.io/a/b:1", "quay.io/a/c@sha256:0", "r.example.com:5000/x"]
    held = policy(**{"quay.io/a": SIGNED, "quay.io/a/c": NO, "*.example.com": SIGNED})
    assert keys(ask(policy=held, images=images)) == ["policy:unsigned:docker.io/nginx"]
    assert ask(policy=held)["verdict"] == "ok" and "except under *.example.com, quay.io/a" in str(
        ask(policy=held)["notes"]
    )
    held = policy(SIGNED, **{"docker.io/library/nginx:latest": ANY})
    assert keys(ask(policy=held, images=["index.docker.io/nginx", "docker.io/library/nginx:1"])) == [
        "policy:exception:docker.io/library/nginx:latest",
        "policy:unsigned:index.docker.io/nginx",
    ]
    both = policy(ANY + SIGNED)
    assert ask(policy=both, images=images)["verdict"] == "ok"  # every requirement has to hold
    many = ask(policy=policy(), images=[f"q.io/a{n}" for n in range(30)])
    assert len(keys(many)) == 21 and "10 more images" in str(many["findings"])
    assert open_(ask(crio=crio(), images=["nginx"])) == ["policy"]


def test_an_image_without_a_registry() -> None:
    held = policy(SIGNED, **{"quay.io/ok": ANY})

    def of(image: str, text: str = "") -> Obj:
        return ask(policy=held, images=[image], registries=[("registries.conf", text)] if text else [])

    assert open_(of("ok/x:1")) == ["policy:short-names"]
    two = 'unqualified-search-registries = ["docker.io", "quay.io"]'
    r = of("ok/x:1", two)
    assert keys(r)[1:] == ["policy:unsigned:ok/x:1"] and "as quay.io/ok/x:1" in str(r["findings"])
    assert len(keys(of("nginx", two))) == 1
    alias = '\n[aliases]\nnginx = "quay.io/ok/nginx"'
    assert keys(of("nginx:1", two + alias))[1:] == ["policy:unsigned:nginx:1"]
    assert len(keys(of("ok/x", "unqualified-search-registries = []"))) == 1  # CRI-O refuses the name
    assert open_(of("ok/x", "x = 1")) == ["registries:registries.conf", "policy:short-names"]


def test_a_login_in_a_place_that_takes_none() -> None:
    conf = 'unqualified-search-registries = ["http://u:S3cr3t@h", "b"]\n[aliases]\nn = "u:S3cr3t@h/n"'
    r = ask(policy=policy(), images=["x", "n"], registries=[("r.conf", conf)])
    assert len(keys(r)) == 2 and "S3cr3t" not in json.dumps(r)
    assert node_runtime._no_login("u:S3cr3t@http://h") == "(not shown)@http://h"


def test_an_exception_in_a_policy_that_asks() -> None:
    for scope, by in (("a.b.c", "*.b.c"), ("a.b.c:5/x:1", "*.b.c"), ("a.b.c:5/x@sha256:1", "a.b.c:5/x"),
                      ("a.b.c:5/y/x", "a.b.c:5"), ("*.b.c", "*.c"),
                      ("a.b/x/y", "a.b/x"), ("a.b/x:1", "a.b/x")):  # fmt: skip
        r = ask(policy=policy(ANY, **{scope: ANY, by: SIGNED}))
        assert [f["acceptAs"] for f in r["findings"]] == [f"policy:exception:{scope}"] and f"for {by} it" in str(
            r["findings"]
        ), (scope, by)
        assert keys(ask(policy=policy(ANY, **{scope: SIGNED, by: ANY}))) == []
    assert keys(ask(policy=policy(NO, **{"": ANY}))) == ["policy:exception:"]
    assert keys(ask(policy=policy(ANY, **{"quay.io": SIGNED, "quay.io/a": ANY}))) == ["policy:exception:quay.io/a"]
    assert keys(ask(policy=policy(ANY, **{"quay.io": SIGNED, "docker.io": ANY}))) == []


@pytest.mark.parametrize(
    "text",
    ["{", "\udcff", "[]", "{}",
     '{"default": []}', '{"default": [{"type": "maybe"}]}', '{"default": 5}', '{"default": [{}]}',
     '{"default": [{"type": "reject"}], "default": [{"type": "insecureAcceptAnything"}]}', "[" * 100_000],
)  # fmt: skip
def test_a_policy_crio_refuses_is_open(text: str) -> None:
    r = ask(policy=text, images=["nginx"])
    assert (r["verdict"], open_(r)) == ("not-determined", ["policy"])


@pytest.mark.parametrize(
    ("image", "scopes"),
    [
        (
            "docker.io/nginx",
            ["docker.io/library/nginx:latest", "docker.io/library/nginx", "docker.io/library", "docker.io", "*.io", ""],
        ),
        ("a.b.c:5/x@sha256:1", ["a.b.c:5/x@sha256:1", "a.b.c:5/x", "a.b.c:5", "*.b.c", "*.c", ""]),
        ("localhost/x:1", ["localhost/x:1", "localhost/x", "localhost", ""]),
        ("q.io/x:1@sha256:2", ["q.io/x@sha256:2", "q.io/x", "q.io", "*.io", ""]),
    ],
)
def test_the_scopes_of_an_image(image: str, scopes: list[str]) -> None:
    assert node_runtime._scopes(image) == scopes


# -- the command -------------------------------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def put(name: str, text: str) -> str:
        at = tmp_path / name
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_text(text)
        return str(at)

    dump = put("c.toml", containerd(images={"registry": {"config_path": "/certs"}}))
    info, hosts = put("info.json", json.dumps(INFO)), put("certs/q.io/hosts.toml", "skip_verify = true")
    given = ["posture", "runtime", "--containerd", dump, "--crictl-info", info, "--hosts", str(Path(hosts).parents[1])]
    assert main(["--format", "json", *given]) == 1
    assert keys(json.loads(capsys.readouterr().out)) == ["containerd:unchecked:q.io"]
    assert main(["posture", "runtime", "--containerd", dump]) == 5
    assert "give a copy with --hosts" in capsys.readouterr().out
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p"},
        "spec": {"containers": [{"name": "c", "image": "q.io/nginx"}]},
    }
    held = [
        *("posture", "runtime", "--signature-policy", put("policy.json", policy())),
        "-f",
        put("p.json", json.dumps(pod)),
    ]
    assert main(held) == 1 and "q.io/nginx runs without anybody having signed it" in capsys.readouterr().out
    assert (
        main(["posture", "runtime"]) == 2
        and main(["posture", "runtime", "--hosts", str(tmp_path), "--crio", dump]) == 2
    )
    (tmp_path / "raw").write_bytes(b"\xff")
    for flag in ("--containerd", "--crio", "--registries", "--signature-policy"):
        assert main(["posture", "runtime", flag, str(tmp_path / "raw")]) == 5, flag
        for no_file in (str(tmp_path), "/dev/zero", str(tmp_path / "none")):
            assert main(["posture", "runtime", flag, no_file]) == 2, (flag, no_file)
    empty = put("cm.json", json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}}))
    assert main(["posture", "runtime", "--signature-policy", held[3], "-f", empty]) == 2


def test_a_copy_of_the_hosts_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dump, info = tmp_path / "c.toml", tmp_path / "i.json"
    dump.write_text(containerd(images=CERTS))
    info.write_text(json.dumps(INFO))

    def of(root: Path) -> int:
        return main(["posture", "runtime", "--containerd", str(dump), "--crictl-info", str(info), "--hosts", str(root)])

    root = tmp_path / "certs.d"
    (root / "q.io").mkdir(parents=True)
    assert of(root) == 0  # a registry with certificates alone
    (root / "q.io" / "hosts.toml").write_bytes(b"# \xff\n")
    assert of(root) == 1 and "passes over" in capsys.readouterr().out
    assert of(tmp_path) == 2 and of(root / "q.io") == 2 and of(root / "none") == 2
    (root / "q.io" / "hosts.toml").unlink()
    (root / "q.io" / "hosts.toml").symlink_to("/nowhere/hosts.toml")
    assert of(root) == 2
