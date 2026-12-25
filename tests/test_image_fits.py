"""`kube-noob build fits` (G650): whether an image has the programs and the user a pod asks it for."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import fits, oci
from kube_noob.cli import main
from tests.test_image_contents import Capable, Entry, image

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
    assert fits.exit_code(of(elf(LOADER)[:64])) == 5, "the loader is not in the head"
    assert fits.exit_code(of(b"\x7fELF")) == 5
    big = bytearray(elf())
    big[5], big[16:20] = 2, struct.pack(">HH", 2, 8)
    assert ids(of(bytes(big))) == ["command-other-machine"], "MIPS"
    unlinked = bytearray(elf())
    unlinked[16] = 1
    assert ids(of(bytes(unlinked))) == ["command-no-program"]
    assert fits.exit_code(of(elf(machine=40), "linux/arm64")) == 5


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


def test_a_program_anywhere_is_looked_into(tmp_path: Path) -> None:
    app: list[Entry] = [("app/server", elf("/lib/ld-musl-x86_64.so.1"), 0o755), ("app/run", "echo\n", 0o755),
                        ("usr/lib/git-core/git", elf("/lib/none"), 0o755),
                        ("usr/bin/git", "= usr/lib/git-core/git", 0o755)]  # fmt: skip
    assert ids(run(tmp_path, pod(["/app/server"]), app)) == ["command-needs"]
    assert ids(run(tmp_path, pod(["/app/run"]), app)) == ["command-no-program"]
    assert ids(run(tmp_path, pod(["git"]), app)) == ["command-needs"]


def test_an_interpreter_has_to_start_too(tmp_path: Path) -> None:
    held: list[Entry] = [
        ("opt/interp", elf(), 0o644),
        ("usr/bin/python3", elf("/lib/none"), 0o755),
        ("opt/other", elf(machine=183), 0o755),
        ("opt/self", "#!/opt/self\n", 0o755),
        ("lib/closed.so", elf(), 0o644),
        ("opt/linked", elf("/lib/closed.so"), 0o755),
    ]

    def of(first: str) -> list[str]:
        return ids(run(tmp_path, pod(["/opt/run"]), held, [("opt/run", first, 0o755)]))

    assert of("#!/opt/interp\n") == ["command-denied"]
    assert of("#!/usr/bin/python3\n") == of("#!/usr/bin/env python3\n") == ["command-needs"]
    assert of("#!/opt/other\n") == ["command-other-machine"] and of("#!/opt/self\n") == ["command-needs"]
    assert of("#!\n") == ["command-no-program"]
    assert of("#!/bin/sh\0junk") == of("#!\t/bin/sh\t-e \n") == of("#!/bin/sh") == []
    assert of("#!/bin/sh\x0b-e\n") == ["command-needs"], "only a space or a tab ends the name"
    assert of("#!/" + "a" * 300 + "\n") == ["command-no-program"], "past what the kernel reads"
    assert of("#!/usr/bin/env dash -e\n") == ["command-needs"], "one word for env"
    assert of("#!/usr/bin/env -S A=1 dash -e\n") == []
    assert ids(run(tmp_path, pod(["/opt/linked"]), held)) == ["command-denied"]


def test_a_script_has_to_be_readable_by_its_user(tmp_path: Path) -> None:
    held: list[Entry] = [("opt/run", "#!/bin/sh\n", 0o711)]
    assert ids(run(tmp_path, pod(["/opt/run"], securityContext={"runAsUser": 1000}), held)) == ["command-denied"]
    assert ids(run(tmp_path, pod(["/opt/run"]), held)) == []


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (["/bin/sh", "-c", "--", "while true; do sleep 30; done;"], []),
        (["/bin/sh", "-c", "--", "gone"], ["command-missing"]),
        (["sh", "-c", "exec -a myname web"], []),
        (["sh", "-c", "/srv/bin/bare"], []),
        (["sh", "-c", "/srv/bin/empty || exit 1"], []),
        (["/srv/bin/bare"], ["command-no-program"]),
        (["sh", "-eo", "pipefail", "-c", "web"], []),
        (["sh", "-eo", "pipefail", "-c", "gone"], ["command-missing"]),
        (["sh", "-c"], []),
        (["sh", "/srv/bin/bare"], []),
        (["/usr/local/bin/web/"], ["command-missing"]),
        (["/none/../usr/local/bin/web"], ["command-missing"]),
        (["/usr/local/bin/web/../web"], ["command-missing"]),
        (["/srv/bin/../bin/start.sh"], []),
    ],
)
def test_lines_and_paths_as_the_shell_and_the_kernel_read_them(
    tmp_path: Path, command: list[str], expected: list[str]
) -> None:
    held: list[Entry] = [("srv/bin/bare", "echo hi\n", 0o755), ("srv/bin/empty", "", 0o755)]
    assert ids(run(tmp_path, pod(command), held)) == expected


def test_a_shell_that_reads_files_first_can_have_another_path(tmp_path: Path) -> None:
    for command in (["sh", "-lc", "bundle exec"], ["sh", "-l", "-c", "bundle"], ["sh", "--login", "-c", "bundle"]):
        assert fits.exit_code(run(tmp_path, pod(command))) == 5
    assert run(tmp_path, pod(["sh", "-lc", "web"]))["verdict"] == "fits"
    env = [{"name": "BASH_ENV", "value": "/x"}]
    assert fits.exit_code(run(tmp_path, pod(["sh", "-c", "bundle"], env=env))) == 5
    assert ids(run(tmp_path, pod(["bundle"], env=env))) == ["command-missing"]


@pytest.mark.parametrize("at", ["/opt//tools", "/opt/./tools", "/opt/x/../tools", "/opt/tools/.", "opt/tools"])
def test_a_mount_in_any_spelling_covers(tmp_path: Path, at: str) -> None:
    mounts = {"volumeMounts": [{"name": "v", "mountPath": at}]}
    assert fits.exit_code(run(tmp_path, pod(["/opt/tools/run"], **mounts))) == 5


def test_a_mount_goes_where_the_images_links_lead(tmp_path: Path) -> None:
    held: list[Entry] = [("opt/app", "-> /data/app"), ("data/app/x", "x")]
    for at, command in (("/opt/app", "/data/app/run"), ("/bin/tools", "/usr/bin/tools/run")):
        mounts = {"volumeMounts": [{"name": "v", "mountPath": at}]}
        assert fits.exit_code(run(tmp_path, pod([command], **mounts), held)) == 5


def test_groups_are_those_the_runtime_gives(tmp_path: Path) -> None:
    held: list[Entry] = [
        ("etc/passwd", "app:x:1000:100::/:/bin/sh\n# x:x:1:1\n  late:x:1001:1001::/:\nsvc:x:1002\n"),
        ("etc/group", "app:x:1000:app\nmore:x:2000:app\n"),
        ("opt/zero", elf(), 0o750, 0, 0),
        ("opt/own", elf(), 0o750, 0, 1000),
        ("opt/more", elf(), 0o750, 0, 2000),
        ("shut", None, 0o700, 1000, 1000),
        ("shut/run", elf(), 0o755),
    ]

    def of(name: str, box: Any = None, **whole: Any) -> list[str]:
        o = pod([f"/{name}"], spec={"securityContext": whole}, securityContext=box or {})
        return ids(run(tmp_path, o, held))

    assert of("opt/zero", runAsUser=1000, supplementalGroups=[0]) == []
    assert of("opt/own", runAsUser=1000) == ["command-denied"], "a group with the user's name is not added"
    assert of("opt/more", runAsUser=1000) == []
    assert of("opt/more", runAsUser=1000, supplementalGroupsPolicy="Strict") == ["command-denied"]
    assert of("shut/run", runAsUser=0) == []
    assert of("shut/run", {"capabilities": {"drop": ["ALL"]}}, runAsUser=0) == ["command-denied"]
    assert of("shut/run", {"capabilities": {"drop": ["ALL"], "add": ["DAC_OVERRIDE"]}}, runAsUser=0) == []
    only_crio = pod(["/shut/run"], securityContext={"capabilities": {"drop": ["ALL"], "add": ["CAP_DAC_OVERRIDE"]}})
    assert run(tmp_path, only_crio, held)["verdict"] == "not-determined"
    assert ids(run(tmp_path, pod(["/opt/zero"]), held, User="late")) == ["command-denied"]
    assert fits.exit_code(run(tmp_path, pod(["web"]), held, User="svc")) == 5


def test_a_path_that_is_empty_relative_or_there_twice(tmp_path: Path) -> None:
    assert run(tmp_path, pod(["web"]), Env=["PATH=/nowhere", "PATH=/usr/local/bin"])["verdict"] == "fits"
    assert ids(run(tmp_path, pod(["web"]), Env=["PATH="])) == ["command-missing"]
    env = [{"name": "PATH", "value": "bin:/usr/local/bin"}]
    more: list[Entry] = [("srv/bin/web", elf(), 0o755)]
    assert ids(run(tmp_path, pod(["web"], env=env, workingDir="/srv"), more)) == ["command-relative"]
    line = ["/bin/sh", "-c", "start.sh"]
    assert run(tmp_path, pod(line, env=env, workingDir="/srv"), more)["verdict"] == "fits"


def test_a_folder_that_was_deleted_gives_no_rights(tmp_path: Path) -> None:
    layers: list[list[Entry]] = [[("app", None, 0o700)], [(".wh.app", "")], [("app/bin/run", elf(), 0o755)]]
    o = pod(["/app/bin/run"], securityContext={"runAsUser": 1000})
    assert run(tmp_path, o, *layers)["verdict"] == "fits"


def test_a_processor_it_does_not_know_is_no_finding(tmp_path: Path) -> None:
    def of(machine: int, platform: str, order: str = "<") -> Obj:
        data = bytearray(elf(machine=machine))
        data[5] = 1 if order == "<" else 2
        data[16:20] = struct.pack(f"{order}HH", 2, machine)
        return run(tmp_path, pod(["/opt/x"]), [("opt/x", bytes(data), 0o755)], platforms=(platform,))

    assert of(8, "linux/mips64le")["verdict"] == of(8, "linux/mips64", ">")["verdict"] == "fits"
    assert of(258, "linux/loong64")["verdict"] == of(99, "linux/new")["verdict"] == "fits"
    assert ids(of(99, "linux/amd64")) == ["command-other-machine"]
    narrow = bytearray(elf())
    narrow[4] = 1
    r = run(tmp_path, pod(["/opt/x"]), [("opt/x", bytes(narrow), 0o755)])
    assert fits.exit_code(r) == 5 and "x32" in said(r)


def test_a_loader_named_far_into_the_file(tmp_path: Path) -> None:
    def far(loader: str) -> bytes:
        data = bytearray(elf(loader))
        name = loader.encode() + b"\0"
        data[72:80] = struct.pack("<Q", 100_000)
        return bytes(data).ljust(100_000, b"\0") + name

    assert run(tmp_path, pod(["/opt/x"]), [("opt/x", far(LOADER), 0o755)])["verdict"] == "fits"
    assert ids(run(tmp_path, pod(["/opt/x"]), [("opt/x", far("/lib/none"), 0o755)])) == ["command-needs"]


def test_a_shell_told_by_the_image_to_read_a_file_first(tmp_path: Path) -> None:
    env = ["PATH=/usr/bin", "BASH_ENV=/etc/env.sh"]
    assert fits.exit_code(run(tmp_path, pod(["sh", "-c", "tool"]), Env=env)) == 5
    zsh: list[Entry] = [("usr/bin/zsh", elf(), 0o755)]
    assert fits.exit_code(run(tmp_path, pod(["zsh", "-c", "tool"]), zsh)) == 5


@pytest.mark.parametrize("name", ["passwd", "group"])
def test_accounts_that_were_not_read_settle_nothing(tmp_path: Path, name: str) -> None:
    held: list[Entry] = [
        (f"etc/{name}", f"-> ../usr/etc/{name}"),
        (f"usr/etc/{name}", "x:x:5:5"),
        ("opt/tool", elf(), 0o750, 0, 2000),
        ("opt/open", elf(), 0o755),
    ]
    user = {"securityContext": {"runAsUser": 1000}}
    assert fits.exit_code(run(tmp_path, pod(["/opt/tool"], **user), held)) == 5
    assert run(tmp_path, pod(["/opt/open"], **user), held)["verdict"] == "fits"
    zero: list[Entry] = [("opt/zero", elf(), 0o750, 0, 0)]
    r = run(tmp_path, pod(["/opt/zero"], **user), held, zero)
    assert r["verdict"] == "not-determined", "its first group is not known, and is not 0"
    less: list[Entry] = [("opt/less", elf(), 0o705, 0, 1000)]
    assert run(tmp_path, pod(["/opt/less"], **user), held, less)["verdict"] == "not-determined"
    strict = {"securityContext": {"supplementalGroupsPolicy": "Strict"}}
    user["securityContext"]["runAsGroup"] = 1000
    assert ids(run(tmp_path, pod(["/opt/tool"], spec=strict, **user), held)) == ["command-denied"]


def test_root_that_may_only_read(tmp_path: Path) -> None:
    held: list[Entry] = [("shut", None, 0o700, 5, 5), ("shut/run", elf(), 0o755), ("shut/no", elf(), 0o700, 5, 5)]
    caps = {"securityContext": {"capabilities": {"drop": ["ALL"], "add": ["DAC_READ_SEARCH"]}}}
    assert run(tmp_path, pod(["/shut/run"], **caps), held)["verdict"] == "fits"
    assert ids(run(tmp_path, pod(["/shut/no"], **caps), held)) == ["command-denied"]


def test_env_starts_anew_and_can_lead_back(tmp_path: Path) -> None:
    chain: list[Entry] = [(f"usr/bin/s{i}", f"#!/usr/bin/env s{i + 1}\n", 0o755) for i in range(8)]
    assert run(tmp_path, pod(["s0"]), [*chain, ("usr/bin/s8", elf(), 0o755)])["verdict"] == "fits"
    assert fits.exit_code(run(tmp_path, pod(["s0"]), [*chain, ("usr/bin/s8", "#!/usr/bin/env s0\n", 0o755)])) == 5


def test_an_empty_path_is_the_working_directory_to_a_shell(tmp_path: Path) -> None:
    env = [{"name": "PATH", "value": ""}]
    o = pod(["/bin/sh", "-c", "web"], env=env, workingDir="/usr/local/bin")
    assert run(tmp_path, o)["verdict"] == "fits"


def test_what_is_taken_whole_may_set_path(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", BASE)

    def of(command: str, prefix: str = "", *given: Obj) -> Obj:
        o = pod([command], envFrom=[{"configMapRef": {"name": "x"}, "prefix": prefix}])
        return fits.report(layout, [o, *given], ["registry.example.com/web:1.4"])

    def held(*names: str) -> Obj:
        return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}, "data": dict.fromkeys(names, "/x")}

    r = of("web")
    assert r["verdict"] == "fits" and "ConfigMap x could set another" in r["containers"][0]["notes"][0]
    assert fits.exit_code(of("tool")) == 5
    assert ids(of("tool", "APP_")) == ids(of("tool", "", held("A"))) == ["command-missing"]
    assert not of("web", "", held("A"))["containers"][0]["notes"]
    assert fits.exit_code(of("tool", "PA", held("TH"))) == fits.exit_code(of("web", "", held("PATH"))) == 5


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


def test_a_number_no_node_takes_is_no_user(tmp_path: Path) -> None:
    for user in ("3000000000", "-1", "9" * 20, "9" * 5000):
        r = run(tmp_path, pod(["web"], securityContext={"runAsNonRoot": True}), User=user)
        assert ids(r) == ["user-missing", "user-not-shown"]
        assert ids(run(tmp_path, pod(["web"]), User=user)) == ["user-missing"]
    assert run(tmp_path, pod(["web"], securityContext={"runAsNonRoot": True}), User="+1000")["verdict"] == "fits"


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


def test_every_kind_of_container_is_looked_at(tmp_path: Path) -> None:
    template = {"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "t"}, "template": pod(["gone"])}
    assert ids(run(tmp_path, template)) == ["command-missing"]
    held = {"name": "debug", "image": "registry.example.com/web:1.4", "command": ["gone"]}
    assert ids(run(tmp_path, pod(["web"], spec={"ephemeralContainers": [held]}))) == ["command-missing"]
    for kind, at in (("CronJob", ("jobTemplate", "spec", "template")), ("Deployment", ("template",))):
        spec: Any = pod(["gone"])
        for key in reversed(at):
            spec = {key: spec}
        o = {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": "x"}, "spec": spec}
        assert ids(run(tmp_path, o)) == ["command-missing"], kind


def test_a_large_list_of_users_is_read_once(tmp_path: Path) -> None:
    held: list[Entry] = [("etc/passwd", "app:x:1000:1000::/:/bin/sh\n" * 100_000)]
    many = [pod(["web"]) for _ in range(40)]
    layout = image(tmp_path / "img", BASE, held, User="app")
    r = fits.report(layout, many, ["registry.example.com/web:1.4"])
    assert fits.exit_code(r) == 5 and "was not read" in said(r)


def test_a_pod_for_windows_is_named(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", BASE)
    other = pod(["x"], spec={"os": {"name": "windows"}})
    r = fits.report(layout, [pod(["web"]), other], ["registry.example.com/web:1.4"])
    assert r["verdict"] == "fits" and "is for Windows" in r["notes"][0]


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


# -- capabilities of the program's file ------------------------------------------------------------------------------


def capable(bits: int, effective: bool = True, root: int | None = None) -> bytes:
    """The attribute security.capability, as setcap writes it."""
    magic = (0x02000000 if root is None else 0x03000000) | effective
    held = struct.pack("<5I", magic, bits & 0xFFFFFFFF, 0, bits >> 32, 0)
    return held if root is None else held + struct.pack("<I", root)


LOW, RAW, LOCK = 1 << 10, 1 << 13, 1 << 14  # NET_BIND_SERVICE, NET_RAW, IPC_LOCK


def _caps(tmp_path: Path, raw: bytes, spec: Any = None, **own: Any) -> Obj:
    layer: list[Entry] = [("usr/local/bin/caddy", Capable(elf(), raw), 0o755)]
    return run(tmp_path, pod(["caddy"], spec=spec, securityContext=own), layer)


@pytest.mark.parametrize(
    ("bits", "own", "fits_"),
    [
        (LOW, {}, True),
        (LOW, {"capabilities": {"drop": ["ALL"]}}, False),
        (LOW, {"capabilities": {"drop": ["all"]}, "runAsUser": 1000}, False),
        (LOW, {"capabilities": {"drop": ["net_bind_service"]}}, False),
        (LOW, {"capabilities": {"drop": ["CHOWN"]}}, True),
        (LOW, {"capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]}}, True),
        (LOW, {"capabilities": {"drop": ["ALL"], "add": ["ALL"]}}, False),
        (LOW | LOCK, {}, False),
        (LOCK, {"capabilities": {"add": ["IPC_LOCK"]}}, True),
        (LOCK, {"capabilities": {"add": ["ALL"]}}, True),
        (LOCK, {"capabilities": {"add": ["ALL"], "drop": ["IPC_LOCK"]}}, False),
        (LOCK, {"privileged": True, "capabilities": {"drop": ["ALL"]}}, True),
        (1 << 39, {}, False),  # BPF, in the second half of the attribute
        (RAW, {"capabilities": {"add": ["NET_RAW"]}}, True),
    ],
)
def test_a_program_that_asks_for_a_capability_the_container_may_not_have(
    tmp_path: Path, bits: int, own: Obj, fits_: bool
) -> None:
    r = _caps(tmp_path, capable(bits), **own)
    assert ids(r) == ([] if fits_ else ["command-capability"]), said(r)
    assert r["verdict"] == ("fits" if fits_ else "does-not-fit")


def test_what_the_two_runtimes_differ_on_is_open(tmp_path: Path) -> None:
    r = _caps(tmp_path, capable(RAW))
    assert (r["verdict"], ids(r)) == ("not-determined", []) and "CRI-O" in said(r)
    assert ids(_caps(tmp_path / "b", capable(RAW), capabilities={"drop": ["ALL"]})) == ["command-capability"]


def test_only_from_its_start_does_it_need_them(tmp_path: Path) -> None:
    drop: Obj = {"capabilities": {"drop": ["ALL"]}}
    assert _caps(tmp_path, capable(LOW, effective=False), **drop)["verdict"] == "fits"
    assert _caps(tmp_path / "none", capable(0), **drop)["verdict"] == "fits"
    r = _caps(tmp_path / "b", capable(LOW), runAsUser=1000, allowPrivilegeEscalation=False)
    assert r["verdict"] == "fits" and "starts without the capabilities of its file (NET_BIND_SERVICE)" in said(r)


def test_capabilities_for_another_user_namespace(tmp_path: Path) -> None:
    drop: Obj = {"capabilities": {"drop": ["ALL"]}}
    assert _caps(tmp_path, capable(LOW, root=100000), **drop)["verdict"] == "fits"
    assert _caps(tmp_path / "b", capable(LOW, root=100000), {"hostUsers": False}, **drop)["verdict"] == "not-determined"
    assert ids(_caps(tmp_path / "c", capable(LOW, root=0), **drop)) == ["command-capability"]


@pytest.mark.parametrize(
    "raw", [b"", b"\x01", capable(LOW)[:-1], b"\x00\x00\x00\x04" + bytes(16), capable(LOW) + b"\0"]
)
def test_a_form_no_kernel_stores_is_open(tmp_path: Path, raw: bytes) -> None:
    r = _caps(tmp_path, raw)
    assert (r["verdict"], ids(r)) == ("not-determined", []), said(r)


def test_the_file_that_counts(tmp_path: Path) -> None:
    """The last layer's file, both names of one file, and of a script its interpreter."""
    first: list[Entry] = [("usr/local/bin/caddy", Capable(elf(), capable(LOW)), 0o755)]
    p = pod(["caddy"], securityContext={"capabilities": {"drop": ["ALL"]}})
    assert run(tmp_path / "a", p, first, [("usr/local/bin/caddy", elf(), 0o755)])["verdict"] == "fits"
    assert (
        run(tmp_path / "b", p, first, [("usr/local/bin/other", "= usr/local/bin/caddy")])["verdict"] == "not-determined"
    )
    assert run(tmp_path / "c", p, first, [("usr/local/bin/.wh.caddy", "")], [first[0]])["verdict"] == "does-not-fit"
    script: list[Entry] = [("usr/local/bin/job", "#!/usr/local/bin/caddy\n", 0o755)]
    p["spec"]["containers"][0]["command"] = ["job"]
    assert ids(run(tmp_path / "d", p, first, script)) == ["command-capability"]
    own: list[Entry] = [("usr/local/bin/job", Capable(b"#!/bin/sh\n", capable(LOW)), 0o755)]
    assert run(tmp_path / "e", p, own)["verdict"] == "fits"


@pytest.mark.parametrize(
    ("bits", "asked", "verdict"),
    [
        (LOCK, {"add": ["CAP_IPC_LOCK"]}, "not-determined"),
        (LOCK, {"add": ["cap_ipc_lock"]}, "does-not-fit"),
        (LOW, {"drop": ["CAP_NET_BIND_SERVICE"]}, "not-determined"),
        (LOW, {"drop": ["cap_net_bind_service"]}, "fits"),
        (LOW, {"drop": ["ALL"], "add": ["CAP_NET_BIND_SERVICE"]}, "not-determined"),
    ],
)
def test_a_name_with_its_prefix_is_not_the_same_everywhere(tmp_path: Path, bits: int, asked: Obj, verdict: str) -> None:
    r = _caps(tmp_path, capable(bits), capabilities=asked)
    assert r["verdict"] == verdict and "a name goes without CAP_" in said(r)


def test_nothing_fits_an_image_that_was_not_read_whole(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", BASE, [("usr/local/bin/web", Capable(elf(), capable(LOW)), 0o755)])
    last = json.loads((layout / "index.json").read_text())["manifests"][0]["digest"].partition(":")[2]
    made = json.loads((layout / "blobs/sha256" / last).read_text())["layers"][-1]["digest"].partition(":")[2]
    (layout / "blobs/sha256" / made).write_bytes(b"spoiled")
    for command in (["web"], ["/srv"]):
        r = fits.report(layout, [pod(command)], ["registry.example.com/web:1.4"], None, ())
        assert (r["verdict"], ids(r)) == ("not-determined", []) and "a layer was not read" in said(r)
    r = fits.report(layout, [pod(["web"], securityContext={"runAsNonRoot": True})], ["registry.example.com/web:1.4"])
    assert ids(r) == ["user-root"]  # the config was read


@pytest.mark.parametrize(
    "command",
    [
        ["init", "--", "caddy"],
        ["/srv/bin/start.sh", "caddy", "run"],
        ["sh", "-c", "cd / && caddy run"],
        ["sh", "-c", "cd / && 'caddy'>/dev/null"],
    ],
)
def test_a_program_that_another_one_starts(tmp_path: Path, command: list[str]) -> None:
    layer: list[Entry] = [
        ("usr/local/bin/caddy", Capable(elf(), capable(LOW)), 0o755), ("usr/local/bin/init", elf(), 0o755),
    ]  # fmt: skip
    r = run(tmp_path, pod(command, securityContext={"capabilities": {"drop": ["ALL"]}}), layer)
    assert (r["verdict"], ids(r)) == ("not-determined", []) and "whether it starts /usr/local/bin/caddy" in said(r)
    assert run(tmp_path / "b", pod(command), layer)["verdict"] == "fits"
    env = [{"name": "BIN", "value": "caddy"}]
    named = pod(["init", "$(BIN)", "$(NONE)"], env=env, securityContext={"capabilities": {"drop": ["ALL"]}})
    assert run(tmp_path / "e", named, layer)["verdict"] == "not-determined"
    plain = run(tmp_path / "c", pod(["sh", "-c", "caddy"], securityContext={"capabilities": {"drop": ["ALL"]}}), layer)
    assert ids(plain) == ["command-capability"] and "whether it starts" not in said(plain)


def test_a_wrapped_program_that_one_runtime_refuses(tmp_path: Path) -> None:
    layer: list[Entry] = [("usr/local/bin/init", elf(), 0o755)]
    for bits, asked in ((RAW, {}), (LOW, {"drop": ["ALL"], "add": ["CAP_NET_BIND_SERVICE"]})):
        more: list[Entry] = [*layer, ("usr/local/bin/caddy", Capable(elf(), capable(bits)), 0o755)]
        r = run(tmp_path / str(bits), pod(["init", "caddy"], securityContext={"capabilities": asked}), more)
        assert r["verdict"] == "not-determined" and "whether it starts" in said(r), said(r)


def test_a_script_that_root_can_read_on_one_runtime(tmp_path: Path) -> None:
    layer: list[Entry] = [("srv/job.sh", "#!/bin/sh\n", 0o711, 1000, 1000)]

    def of(**asked: Any) -> Obj:
        return run(tmp_path, pod(["/srv/job.sh"], securityContext={"capabilities": asked}), layer)

    assert of(drop=["CAP_DAC_OVERRIDE"])["verdict"] == "not-determined"
    assert ids(of(drop=["DAC_OVERRIDE"])) == ["command-denied"] and of()["verdict"] == "fits"
    assert ids(of(drop=["ALL"], add=["CAP_ALL"])) == ["command-denied"]


def test_many_programs_with_capabilities_are_not_slow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    layer: list[Entry] = [(f"opt/{n}", Capable(b"x", capable(LOW)), 0o755) for n in range(500)]
    seen: list[bytes] = []
    decode = fits.filecaps.decode
    monkeypatch.setattr(fits.filecaps, "decode", lambda raw: seen.append(raw) or decode(raw))
    drop = {"capabilities": {"drop": ["ALL"]}}
    assert run(tmp_path, pod(["web", "a", "b"], securityContext=drop), layer)["verdict"] == "fits"
    assert len(seen) < 5
