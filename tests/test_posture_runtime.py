"""`kube-noob posture runtime` (G654): the settings of a node's containerd and CRI-O, and the signature policy."""

from __future__ import annotations

import json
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
    img = mix({"registry": {"config_path": ""}}, images or {})
    serve = {"stream_server_address": "127.0.0.1", "enable_tls_streaming": False, **(cri or {})}
    plugins = (
        {"io.containerd.grpc.v1.cri": {**serve, **img, **run}} if old else
        {"io.containerd.grpc.v1.cri": serve, "io.containerd.cri.v1.runtime": run, "io.containerd.cri.v1.images": img}
    )  # fmt: skip
    held = {"version": 2 if old else 3, "root": "/var/lib/containerd", "plugins": plugins,
            "grpc": {"tcp_address": "", "tcp_tls_ca": "", "uid": 0, "gid": 0}}  # fmt: skip
    return toml(mix(held, top))


def crio(runtime: Any = None, image: Any = None, api: Any = None) -> str:
    caps = ["CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "SETGID", "SETUID", "SETPCAP", "NET_BIND_SERVICE", "KILL"]
    run = {"default_capabilities": caps, "selinux": True, "seccomp_profile": "", "apparmor_profile": "crio-default",
           "allowed_devices": ["/dev/fuse", "/dev/net/tun"], "additional_devices": [], "hooks_dir": ["/usr/share/h"],
           "runtimes": {"crun": {"runtime_path": "/usr/libexec/crio/crun",
                                 "allowed_annotations": [node_runtime._ASK]}}}  # fmt: skip
    return toml({"crio": {
        "runtime": mix(run, runtime or {}),
        "image": {"default_transport": "docker://", "insecure_registries": [], **(image or {})},
        "api": {"stream_address": "127.0.0.1", "stream_enable_tls": False, **(api or {})},
    }})  # fmt: skip


INFO = {"config": {"containerd": {"defaultRuntimeName": "runc", "runtimes": {"runc": {"cgroupWritable": False}}},
                   "unsetSeccompProfile": ""}}  # fmt: skip


def ask(accept: Any = (), info: Any = INFO, **given: Any) -> Obj:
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
        ({"cri": {"stream_server_address": "0.0.0.0"}}, "containerd:stream", "medium"),  # noqa: S104
        ({"cri": {"stream_server_address": ""}}, "containerd:stream", "medium"),
        ({"grpc": {"tcp_address": "0.0.0.0:2375"}}, "containerd:tcp", "critical"),
        ({"grpc": {"tcp_address": "10.0.0.1:2375", "tcp_tls_cert": "/c"}}, "containerd:tcp", "critical"),
        ({"grpc": {"tcp_address": "127.0.0.1:2375"}}, "containerd:tcp", "high"),
        ({"grpc": {"gid": 1000}}, "containerd:grpc-gid", "high"),
        (
            {"images": {"registry": {"configs": {"r:5": {"tls": {"insecure_skip_verify": True}}}}}},
            "containerd:unchecked:r:5",
            "high",
        ),
        ({"images": {"registry": {"mirrors": {"*": {"endpoint": ["http://m:5000"]}}}}}, "containerd:http:*", "high"),
        ({"images": {"registry": {"configs": {"r": {"auth": {"password": "S3cr3t"}}}}}}, "containerd:login", "medium"),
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
        {"grpc": {"tcp_address": "0.0.0.0:2375", "tcp_tls_ca": "/ca"}},
        {"images": {"registry": {"mirrors": {"d": {"endpoint": ["http://localhost:5000", "http://127.0.0.1:1", "https://m"]}}}}},
    ]  # fmt: skip
    for changed in fine:
        assert ask(containerd=containerd(**changed))["verdict"] == "ok"


def test_the_newest_form_of_the_server_settings() -> None:
    new = {
        "io.containerd.server.v1.grpc-tcp": {"address": "0.0.0.0:1", "tls_ca": ""},
        "io.containerd.server.v1.ttrpc": {"uid": 7},
    }
    assert keys(ask(containerd=containerd(plugins=new))) == ["containerd:tcp", "containerd:ttrpc-uid"]


def test_the_handlers() -> None:
    def of(**held: Any) -> Obj:
        return ask(containerd=containerd(runtime={"containerd": {"runtimes": {"x": {**HANDLER, **held}}}}))

    assert keys(of(cgroup_writable=True)) == ["containerd:cgroups:x"]
    assert keys(of(pod_annotations=["*"])) == ["containerd:annotations:x"]
    assert keys(of(options={"BinaryName": "/tmp/runc"})) == ["containerd:program:x"]
    assert open_(of(base_runtime_spec="/etc/spec.json")) == ["containerd:base:x"]
    kata = of(runtime_type="io.containerd.kata.v2", pod_annotations=["io.katacontainers.*"])
    assert (
        kata["verdict"] == "ok"
        and "io.containerd.kata.v2" in str(kata["notes"])
        and "io.katacontainers.*" in str(kata["notes"])
    )


def test_a_file_as_it_lies_on_the_disk_leaves_things_open() -> None:
    r = ask(containerd=toml({"version": 3, "imports": ["/etc/containerd/conf.d/*.toml"]}))
    assert open_(r)[0] == "containerd:not-a-dump" and r["verdict"] == "not-determined"
    assert open_(ask(containerd=containerd(disabled_plugins=["io.containerd.grpc.v1.cri"])))[0] == "containerd:no-cri"
    for broken in ("x = [", toml({"plugins": 5}), containerd(runtime={"disable_apparmor": "no"})):
        r = ask(containerd=broken)
        assert r["verdict"] == "not-determined" and "containerd" in open_(r)


def test_the_hosts_files() -> None:
    path = {"registry": {"config_path": "/etc/containerd/certs.d"}}
    assert open_(ask(containerd=containerd(images=path))) == ["containerd:hosts"]

    def of(folder: str, text: str) -> Obj:
        return ask(containerd=containerd(images=path), hosts=[(f"{folder}/hosts.toml", text)])

    assert of("docker.io", 'server = "https://m"\n[host."https://a"]\ncapabilities = ["pull"]')["verdict"] == "ok"
    r = of("r.example_5000_", "skip_verify = true")
    assert keys(r) == ["containerd:unchecked:r.example:5000"] and "r.example:5000" in r["findings"][0]["title"]
    assert keys(of("docker.io", '[host."http://m:5000"]')) == ["containerd:http:docker.io"]
    assert keys(of("docker.io", '[host."https://m"]\nskip_verify = true')) == ["containerd:unchecked:docker.io"]
    assert "every registry without a file of its own" in str(of("_default", 'server = "http://u:pw@m"')["findings"])
    assert "u:pw" not in str(of("_default", 'server = "http://u:pw@m"'))
    assert keys(of("docker.io", "server = [")) == ["containerd:unused:docker.io/hosts.toml"]
    unread = ask(containerd=containerd(), hosts=[("docker.io/hosts.toml", "skip_verify = true")])
    assert unread["verdict"] == "ok" and "does not read" in str(unread["notes"])


def test_a_containerd_that_was_not_started_since() -> None:
    assert open_(ask(containerd=containerd(), info=None)) == ["containerd:running"]
    r = ask(containerd=containerd(runtime={"unset_seccomp_profile": "/p"}))
    assert keys(r) == ["containerd:running"] and "unset_seccomp_profile" in r["findings"][0]["detail"]
    filled = mix(INFO, {"config": {"containerd": {"runtimes": {"runc": {"sandboxer": "podsandbox"}}}}})
    held = {"containerd": {"runtimes": {"runc": {"sandboxer": ""}}}}
    assert ask(containerd=containerd(runtime=held), info=filled)["verdict"] == "ok"
    more = mix(INFO, {"config": {"containerd": {"runtimes": {"nvidia": {}}}}})
    assert keys(ask(containerd=containerd(), info=more)) == ["containerd:running"]
    for odd in ({}, [], {"config": {}}):
        assert open_(ask(containerd=containerd(), info=odd)) == ["containerd:running"]


# -- CRI-O -------------------------------------------------------------------------------------------------------------


def test_crio_as_it_comes_is_ok() -> None:
    r = ask(crio=crio())
    assert r["verdict"] == "ok" and "/usr/share/h" in str(r["notes"]), r
    assert ask(crio=crio(image={"insecure_registries": ["127.0.0.0/8", "localhost:5000"]}))["verdict"] == "ok"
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
        ({"api": {"stream_address": ""}}, "crio:stream"),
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


def test_the_registries_of_crio() -> None:
    def of(held: str) -> Obj:
        return ask(crio=crio(), registries=[("registries.conf", held)])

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
    images = ["nginx", "quay.io/a/b:1", "quay.io/a/c@sha256:0", "r.example.com:5000/x"]
    held = policy(**{"quay.io/a": SIGNED, "quay.io/a/c": NO, "*.example.com": SIGNED})
    assert keys(ask(policy=held, images=images)) == ["policy:unsigned:nginx"]
    assert ask(policy=held)["verdict"] == "ok" and "except under *.example.com, quay.io/a" in str(
        ask(policy=held)["notes"]
    )
    held = policy(SIGNED, **{"docker.io/library/nginx:latest": ANY})
    assert keys(ask(policy=held, images=["nginx", "nginx:1"])) == [
        "policy:exception:docker.io/library/nginx:latest",
        "policy:unsigned:nginx",
    ]
    both = policy(ANY + SIGNED)
    assert ask(policy=both, images=images)["verdict"] == "ok"  # every requirement has to hold
    many = ask(policy=policy(), images=[f"a{n}" for n in range(30)])
    assert len(keys(many)) == 21 and "10 more images" in str(many["findings"])
    assert open_(ask(crio=crio(), images=["nginx"])) == ["policy"]


def test_an_exception_in_a_policy_that_asks() -> None:
    assert keys(ask(policy=policy(NO, **{"": ANY}))) == ["policy:exception:"]
    assert keys(ask(policy=policy(ANY, **{"quay.io": SIGNED, "quay.io/a": ANY}))) == ["policy:exception:quay.io/a"]
    assert keys(ask(policy=policy(ANY, **{"quay.io": SIGNED, "docker.io": ANY}))) == []


@pytest.mark.parametrize(
    "text",
    ["{", "[]", "{}", '{"default": []}', '{"default": [{"type": "maybe"}]}', '{"default": 5}', '{"default": [{}]}',
     '{"default": [{"type": "reject"}], "default": [{"type": "insecureAcceptAnything"}]}', "[" * 100_000],
)  # fmt: skip
def test_a_policy_crio_refuses_is_open(text: str) -> None:
    r = ask(policy=text, images=["nginx"])
    assert (r["verdict"], open_(r)) == ("not-determined", ["policy"])


@pytest.mark.parametrize(
    ("image", "scopes"),
    [
        (
            "nginx",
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
        "spec": {"containers": [{"name": "c", "image": "nginx"}]},
    }
    held = [
        *("posture", "runtime", "--signature-policy", put("policy.json", policy())),
        "-f",
        put("p.json", json.dumps(pod)),
    ]
    assert main(held) == 1 and "nginx runs without anybody having signed it" in capsys.readouterr().out
    assert (
        main(["posture", "runtime"]) == 2
        and main(["posture", "runtime", "--hosts", str(tmp_path), "--crio", dump]) == 2
    )
