"""`kube-noob build fits` (G647): whether an image has the programs and the user a pod asks it for."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import fits, oci
from kube_noob.cli import main
from tests.test_image_contents import Entry, image

Obj = dict[str, Any]


def elf(loader: str = "", machine: int = 62) -> bytes:
    """The head of a 64-bit program: one PT_INTERP when it has a loader."""
    many = 1 if loader else 0
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0, 64, 0, 0, 64, 56, many,
                                                          0, 0, 0)  # fmt: skip
    if loader:
        text = loader.encode() + b"\0"
        head += struct.pack("<IIQQQQQQ", 3, 4, 120, 0, 0, len(text), len(text), 1) + text
    return head.ljust(300, b"\0")


LOADER = "/lib64/ld-linux-x86-64.so.2"
#: A small image: a shell, a program linked against glibc, a static one, scripts, and one user.
BASE: list[Entry] = [
    ("etc/passwd", "root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/srv:/bin/sh\n"),
    ("etc/group", "root:x:0:\napp:x:1000:\nmore:x:2000:app\n"),
    ("usr/bin/dash", elf(LOADER), 0o755),
    ("bin", "-> usr/bin"),
    ("usr/bin/sh", "-> dash"),
    ("usr/bin/env", elf(LOADER), 0o755),
    ("lib64/ld-linux-x86-64.so.2", elf(), 0o755),
    ("usr/local/bin/web", elf(), 0o755),
    ("srv/bin/start.sh", "#!/bin/sh\nexec web\n", 0o755),
]


def pod(command: Any = None, name: str = "registry.example.com/web:1.4", spec: Any = None, **box: Any) -> Obj:
    c = {"name": "c", "image": name, **({"command": command} if command is not None else {}), **box}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [c], **(spec or {})}}


def run(tmp_path: Path, o: Obj, *more: list[Entry], accept: Any = (), **config: Any) -> Obj:
    layout = image(tmp_path / "img", BASE, *more, **config)
    return fits.report(layout, [o], ["registry.example.com/web:1.4"], None, accept)


def ids(r: Obj) -> list[str]:
    return sorted(f["id"] for c in r["containers"] for f in c["findings"] if not f["accepted"])


def said(r: Obj) -> str:
    return json.dumps(r["containers"])


# -- the command -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        ["web"],
        ["/usr/local/bin/web", "--port", "80"],
        ["sh", "-c", "web"],
        ["/bin/sh", "-ec", "exec web --port $PORT"],
        ["/srv/bin/start.sh"],
        ["bin/start.sh"],
        ["./bin/start.sh"],
        ["/srv/../usr/bin/env", "web"],
    ],
)
def test_a_command_that_is_there_fits(tmp_path: Path, command: list[str]) -> None:
    r = run(tmp_path, pod(command, workingDir="/srv"))
    assert (r["verdict"], fits.exit_code(r)) == ("fits", 0), said(r)


@pytest.mark.parametrize("command", [["wbe"], ["/usr/bin/web"], ["start.sh"], [""], ["/srv"], ["/usr/local/bin"]])
def test_a_command_that_is_not_there(tmp_path: Path, command: list[str]) -> None:
    r = run(tmp_path, pod(command))
    assert ids(r) == ["command-missing"] and fits.exit_code(r) == 1


def test_what_runs_is_the_pods_command_or_the_images(tmp_path: Path) -> None:
    given: Any = {"Entrypoint": ["web"], "Cmd": ["gone"]}
    assert run(tmp_path, pod(), **given)["verdict"] == "fits"
    assert run(tmp_path, pod(args=["also-gone"]), **given)["verdict"] == "fits"
    assert ids(run(tmp_path, pod(["gone"]), **given)) == ["command-missing"]
    assert ids(run(tmp_path, pod(), Cmd=["gone"])) == ["command-missing"]
    assert run(tmp_path, pod(args=["web"]), Cmd=["gone"])["verdict"] == "fits"
    assert ids(run(tmp_path, pod())) == ["no-command"]


def test_path_is_the_containers_own(tmp_path: Path) -> None:
    other: list[Entry] = [("opt/tools/bin/tool", elf(), 0o755)]
    assert ids(run(tmp_path, pod(["tool"]), other)) == ["command-missing"]
    assert run(tmp_path, pod(["tool"]), other, Env=["PATH=/opt/tools/bin"])["verdict"] == "fits"
    env = [{"name": "PATH", "value": "/bin:/opt/tools/bin"}]
    assert run(tmp_path, pod(["tool"], env=env), other)["verdict"] == "fits"
    assert ids(run(tmp_path, pod(["web"], env=env), other)) == ["command-missing"]
    for unknown in (
        {"env": [{"name": "PATH", "value": "$(MORE):/bin"}]},
        {"env": [{"name": "PATH", "valueFrom": {"configMapKeyRef": {"name": "x", "key": "y"}}}]},
        {"envFrom": [{"configMapRef": {"name": "x"}}]},
    ):
        assert fits.exit_code(run(tmp_path, pod(["tool"], **unknown), other)) == 5
        assert run(tmp_path, pod(["/opt/tools/bin/tool"], **unknown), other)["verdict"] == "fits"


def test_a_variable_in_the_command_is_open(tmp_path: Path) -> None:
    assert fits.exit_code(run(tmp_path, pod(["$(HOME)/run"]))) == 5


def test_a_volume_may_bring_it_or_hide_it(tmp_path: Path) -> None:
    def mounted(at: str) -> Obj:
        return {"volumeMounts": [{"name": "v", "mountPath": at}]}

    assert fits.exit_code(run(tmp_path, pod(["/srv/bin/start.sh"], **mounted("/srv")))) == 5
    assert fits.exit_code(run(tmp_path, pod(["/tools/x"], **mounted("/tools")))) == 5
    assert fits.exit_code(run(tmp_path, pod(["gone"], **mounted("/usr/local/bin/")))) == 5
    assert fits.exit_code(run(tmp_path, pod(["/bin/sh"], **mounted("/usr/bin")))) == 5, "behind the link"
    assert ids(run(tmp_path, pod(["gone"], **mounted("/data")))) == ["command-missing"]
    assert run(tmp_path, pod(["sh"], **mounted("/data")))["verdict"] == "fits"


# -- what a program needs ----------------------------------------------------------------------------------------------


def test_a_script_needs_its_interpreter(tmp_path: Path) -> None:
    def script(first: str | bytes) -> list[Entry]:
        return [("srv/bin/run", first if isinstance(first, bytes) else f"{first}\necho hi\n", 0o755)]

    def of(first: str | bytes) -> Obj:
        return run(tmp_path, pod(["/srv/bin/run"]), script(first))

    for fine in ("#!/bin/sh", "#! /bin/sh -e", "#!/usr/bin/env sh", "#!/usr/bin/env -S sh -e"):
        assert of(fine)["verdict"] == "fits", fine
    assert ids(of("#!/bin/bash")) == ["command-needs"] and "/bin/bash" in said(of("#!/bin/bash"))
    assert ids(of("#!/usr/bin/env python3")) == ["command-needs"]
    assert ids(of("#!/bin/sh\r")) == ["command-line-ends"]
    assert ids(of("echo hi")) == ["command-no-program"] and ids(of(b"")) == ["command-no-program"]


def test_a_program_needs_its_loader_and_the_right_processor(tmp_path: Path) -> None:
    def of(data: bytes, platform: str = "linux/amd64") -> Obj:
        return run(tmp_path, pod(["/usr/bin/x"]), [("usr/bin/x", data, 0o755)], platforms=(platform,))

    r = of(elf("/lib/ld-musl-x86_64.so.1"))
    assert ids(r) == ["command-needs"] and "no such file or directory" in said(r)
    assert ids(of(elf(machine=183))) == ["command-other-machine"]
    assert of(elf(machine=183), "linux/arm64")["verdict"] == "fits"
    assert of(elf(machine=3))["verdict"] == "fits", "an amd64 kernel runs 32-bit programs"
    r = of(elf(LOADER)[:64])
    assert r["verdict"] == "fits" and "loader" in r["containers"][0]["notes"][0]


def test_who_may_run_it(tmp_path: Path) -> None:
    held: list[Entry] = [
        ("usr/bin/nobody", elf(), 0o644),
        ("usr/bin/mine", elf(), 0o700, 1000, 1000),
        ("usr/bin/ours", elf(), 0o750, 0, 2000),
        ("root", None, 0o700),
        ("root/bin/tool", elf(), 0o755),
    ]

    def of(name: str, user: int, **group: Any) -> list[str]:
        return ids(run(tmp_path, pod([name], securityContext={"runAsUser": user, **group}), held))

    assert of("nobody", 0) == of("nobody", 1000) == ["command-denied"]
    assert of("mine", 0) == of("mine", 1000) == [] and of("mine", 1001) == ["command-denied"]
    assert of("ours", 1000) == [], "the image's /etc/group puts app in it"
    assert of("ours", 1001) == ["command-denied"] and of("ours", 1001, runAsGroup=2000) == []
    assert of("/root/bin/tool", 0) == [] and of("/root/bin/tool", 1000) == ["command-denied"]
    spec = {"securityContext": {"fsGroup": 2000, "runAsUser": 1001}}
    assert ids(run(tmp_path, pod(["ours"], spec=spec), held)) == []


# -- probes and hooks --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("probe", ["livenessProbe", "readinessProbe", "startupProbe"])
def test_a_probe_needs_its_program(tmp_path: Path, probe: str) -> None:
    def of(*command: str) -> list[str]:
        return ids(run(tmp_path, pod(["web"], **{probe: {"exec": {"command": list(command)}}})))

    assert of("web", "--check") == of("sh", "-c", "web --check || exit 1") == []
    assert of("curl", "-f", "http://localhost") == [f"{probe}-missing"]
    assert of("sh", "-c", "curl -f http://localhost:8080/health || exit 1") == [f"{probe}-missing"]
    assert of("sh", "-c", "test -f /tmp/ok") == of("sh", "-c", "[ -f /tmp/ok ]") == [], "the shell's own"
    assert of("sh", "-c", "curl x | grep ok") == of("sh", "-c", "A=1 curl x") == [], "more than one plain command"
    assert run(tmp_path, pod(["web"], **{probe: {"httpGet": {"port": 80}}}))["verdict"] == "fits"


def test_hooks_and_init_containers(tmp_path: Path) -> None:
    hooks = {"postStart": {"exec": {"command": ["gone"]}}, "preStop": {"exec": {"command": ["sleep", "5"]}}}
    r = run(tmp_path, pod(["web"], lifecycle=hooks))
    assert [(f["id"], f["severity"]) for f in r["containers"][0]["findings"]] == [
        ("postStart-missing", "high"),
        ("preStop-missing", "medium"),
    ]
    spec = {"initContainers": [{"name": "i", "image": "registry.example.com/web:1.4", "command": ["gone"]}]}
    r = run(tmp_path, pod(["web"], spec=spec))
    assert ids(r) == ["command-missing"] and r["containers"][0]["container"].endswith("container i")


# -- the user ----------------------------------------------------------------------------------------------------------


def test_the_user_and_run_as_non_root(tmp_path: Path) -> None:
    def of(user: str, **context: Any) -> list[str]:
        return ids(run(tmp_path, pod(["web"], securityContext=context), User=user))

    assert of("app") == of("app:gone") == of("1234") == of("") == []
    assert of("gone") == ["user-missing"] and of("gone", runAsUser=5) == []
    assert of("app", runAsNonRoot=True) == ["user-not-shown"]
    assert of("app", runAsNonRoot=True, runAsUser=1000) == of("1000:0", runAsNonRoot=True) == []
    assert of("", runAsNonRoot=True) == of("0", runAsNonRoot=True) == ["user-root"]
    assert of("1000", runAsNonRoot=True, runAsUser=0) == ["user-root"]
    whole = pod(["web"], spec={"securityContext": {"runAsNonRoot": True}}, securityContext={"runAsNonRoot": False})
    assert ids(run(tmp_path, whole, User="app")) == [], "the container's own setting wins"


def test_a_user_without_a_line_is_a_note(tmp_path: Path) -> None:
    r = run(tmp_path, pod(["web"], securityContext={"runAsUser": 4321}))
    assert r["verdict"] == "fits" and "4321" in r["containers"][0]["notes"][0]


# -- which container ---------------------------------------------------------------------------------------------------


def test_which_containers_use_the_image(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", BASE)
    digest = json.loads((layout / "index.json").read_text())["manifests"][0]["digest"]
    assert fits.report(layout, [pod(["web"], f"other.example.com/x@{digest}")])["verdict"] == "fits"
    r = fits.report(layout, [pod(["web"], "nginx"), pod(["x"], "redis")], ["docker.io/library/nginx:latest"])
    assert r["verdict"] == "fits" and "redis" in r["notes"][0]
    with pytest.raises(oci.LayoutError, match="Name it as they do with --image: they use redis"):
        fits.report(layout, [pod(["x"], "redis")])


def test_every_platform_is_held_to_the_pod(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", BASE, platforms=("linux/amd64", "linux/arm64"))
    r = fits.report(layout, [pod(["/bin/sh"])], ["registry.example.com/web:1.4"])
    assert [c["platform"] for c in r["containers"] if c["findings"]] == ["linux/arm64"]


def test_an_image_that_was_not_read_whole_is_open(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", BASE, [("usr/bin/late", elf(), 0o755)])
    manifest = json.loads((layout / "index.json").read_text())["manifests"][0]["digest"].split(":")[1]
    last = json.loads((layout / "blobs/sha256" / manifest).read_text())["layers"][-1]["digest"].split(":")[1]
    (layout / "blobs/sha256" / last).write_bytes(b"broken")
    names = ["registry.example.com/web:1.4"]
    r = fits.report(layout, [pod(["late"])], names)
    assert fits.exit_code(r) == 5 and r["imageNotRead"]


def test_what_is_accepted_is_what_was_seen(tmp_path: Path) -> None:
    first = run(tmp_path, pod(["gone"]))
    key = first["containers"][0]["findings"][0]["acceptAs"]
    assert run(tmp_path, pod(["gone"]), accept=[key])["verdict"] == "fits"
    assert ids(run(tmp_path, pod(["gone-too"]), accept=[key])) == ["command-missing"]
    assert fits.exit_code(run(tmp_path, pod(["web"]), accept=["x"])) == 5


def test_hostile_text_does_not_reach_the_terminal(tmp_path: Path) -> None:
    bad = "x\x1b[31m\u202e\nHIGH"
    o = pod([bad], bad, readinessProbe={"exec": {"command": [bad]}})
    o["metadata"]["name"] = bad
    layout = image(tmp_path / "img", BASE, User=bad)
    r = fits.report(layout, [o, pod(["x"], bad + "2")], [bad])
    assert r["verdict"] == "does-not-fit"
    for shown in (fits.text(r), json.dumps(r, ensure_ascii=False)):
        assert not {"\x1b", "\u202e"} & set(shown) and "\nHIGH" not in shown


def test_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    layout = image(tmp_path / "img", BASE)
    (tmp_path / "pod.json").write_text(json.dumps(pod(["gone"])))
    given = ["build", "fits", "--image-layout", str(layout), "-f", str(tmp_path / "pod.json")]
    assert main([*given, "--image", "registry.example.com/web:1.4"]) == 1
    assert "HIGH its command is gone, and the image has no such file: it never starts" in capsys.readouterr().out
    assert main(given) == 2
