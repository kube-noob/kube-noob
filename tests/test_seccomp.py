"""`kube-noob posture seccomp` (G643): what a profile lets through, as each runtime reads it."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pytest

from kube_noob import gojson, seccomp
from kube_noob.cli import main
from tests import libseccomp

Obj = dict[str, Any]
ALLOW, ERRNO, LOG = "SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO", "SCMP_ACT_LOG"
NAMESPACES = 0x7E020000
LIB = libseccomp.library()
needs_library = pytest.mark.skipif(LIB is None, reason="libseccomp is not on this machine")


def rule(names: str, action: str = ALLOW, *args: Obj, **more: Any) -> Obj:
    return {"names": names.split(), "action": action, **({"args": list(args)} if args else {}), **more}


def arg(op: str, value: int, two: int = 0, index: int = 0) -> Obj:
    return {"index": index, "value": value, "valueTwo": two, "op": f"SCMP_CMP_{op}"}


#: What the runtime's own profile is made of
CLONE = rule("clone", ALLOW, arg("MASKED_EQ", NAMESPACES))
CLONE3 = rule("clone3", ERRNO, errnoRet=38)
FAMILIES = [rule("socket", ALLOW, arg("EQ", n)) for n in (1, 2, 10, 16)]
SMALL = [rule("read write exit_group"), CLONE, CLONE3, *FAMILIES]


def profile(*rules: Obj, default: str = ERRNO, **more: Any) -> Obj:
    return {"defaultAction": default, "syscalls": [*rules], **more}


def run(o: Any, runtime: str = "", accept: Any = ()) -> Obj:
    parsed = gojson.loads(o) if isinstance(o, str) else gojson.loads(json.dumps(o))
    return seccomp.report([("app.json", parsed)], accept, runtime)


def found(r: Obj) -> dict[str, Obj]:
    return {f["id"]: f for p in r["profiles"] for f in p["findings"] if not f["accepted"]}


def open_(r: Obj) -> str:
    return "\n".join(u["what"] for p in r["profiles"] for u in p["notDetermined"]) + "\n".join(r["notAccepted"])


def notes(r: Obj) -> str:
    return "\n".join(n for p in r["profiles"] for n in p["notes"])


# -- what it lets through ----------------------------------------------------------------------------------------------


def test_a_profile_that_names_what_a_program_needs_is_ok() -> None:
    r = run(profile(*SMALL))
    assert (r["verdict"], seccomp.exit_code(r), notes(r)) == ("ok", 0, ""), open_(r)


@pytest.mark.parametrize(
    ("names", "id_", "severity"),
    [
        ("unshare", "lets-namespaces", "high"),
        ("clone", "lets-namespaces", "high"),
        ("io_uring_setup", "lets-io-uring", "high"),
        ("bpf", "lets-kernel", "medium"),
        ("mount setns", "lets-mounts", "medium"),
        ("open_by_handle_at", "lets-handles", "medium"),
        ("keyctl", "lets-keys", "medium"),
        ("socket", "lets-sockets", "medium"),
        ("reboot", "lets-machine", "medium"),
        ("personality", "lets-rare", "medium"),
    ],
)
def test_each_group_of_dangerous_calls_is_found(names: str, id_: str, severity: str) -> None:
    r = run(profile(rule(names), CLONE3))
    (f,) = found(r).values()
    assert (f["id"], f["severity"], seccomp.exit_code(r)) == (id_, severity, 1)
    assert run(profile(rule(names), CLONE3), accept=[f["acceptAs"]])["verdict"] == "ok"
    assert run(profile(rule(names + " kexec_load swapon"), CLONE3), accept=[f["acceptAs"]])["verdict"] == "at-risk"


def test_the_rule_without_conditions_wins_wherever_it_stands() -> None:
    for rules in ((CLONE, rule("clone")), (rule("clone"), CLONE)):
        assert "clone (user namespace)" in found(run(profile(*rules, CLONE3)))["lets-namespaces"]["title"]
    first = profile(rule("clone3"), CLONE3, CLONE)
    assert "clone3" in found(run(first))["lets-namespaces"]["title"], "of two without conditions the first wins"


def test_a_default_that_allows_or_only_logs() -> None:
    r = run(profile(rule("mount", ERRNO), default=ALLOW))
    assert {"default-allows", "lets-namespaces", "lets-kernel"} <= set(found(r))
    assert "through mount," not in found(r)["lets-mounts"]["title"] and "umount2" in found(r)["lets-mounts"]["title"]
    r = run(profile(default=LOG))
    assert list(found(r)) == ["only-logs"] and found(r)["only-logs"]["severity"] == "high"


def test_a_file_without_a_default_and_calls_is_no_filter() -> None:
    assert found(run({}))["off"]["severity"] == "high"
    assert "off" in found(run({"defaultAction": "", "syscalls": [], "architectures": ["SCMP_ARCH_X86_64"]}))


def test_a_misspelled_call_is_said() -> None:
    r = run(profile(rule("mount unsahre", ERRNO), default=ALLOW))
    assert "unsahre: no call" in notes(r) and "unshare" in found(r)["lets-namespaces"]["title"]


def test_an_error_that_keeps_threads_from_starting_is_said() -> None:
    assert "glibc 2.34" in notes(run(profile(CLONE)))
    assert "glibc" not in notes(run(profile(CLONE, defaultErrnoRet=38)))


def test_conditions_that_were_not_seen_to_hold_are_open() -> None:
    odd = rule("mount", ALLOW, arg("EQ", 1), arg("EQ", 2, index=1))
    assert "mount: for some arguments" in open_(run(profile(odd, *SMALL)))
    mixed = [rule("socket", ALLOW, arg("EQ", 38), arg("EQ", 5, index=1)), rule("socket", ALLOW, arg("GT", 40))]
    r = run(profile(*mixed, CLONE, CLONE3))
    assert "socket (AF_ALG)" in open_(r) and seccomp.exit_code(r) != 0


def test_an_agent_that_decides_is_open() -> None:
    assert "SCMP_ACT_NOTIFY" in open_(run(profile(rule("mount", "SCMP_ACT_NOTIFY"), *SMALL)))


def test_a_comparison_that_a_bit_above_steps_around() -> None:
    """containerd's own way to refuse two families, up to 2.4.1: everything below, between and above them."""
    ranges = [rule("socket", ALLOW, arg("LT", 38)), rule("socket", ALLOW, arg("EQ", 39)),
              rule("socket", ALLOW, arg("GT", 40))]  # fmt: skip
    f = found(run(profile(*ranges, CLONE, CLONE3)))
    assert list(f) == ["upper-half"] and "AF_ALG" in f["upper-half"]["title"] and "AF_VSOCK" in f["upper-half"]["title"]
    assert not found(run(profile(*SMALL)))
    masked = rule("socket", ERRNO, arg("MASKED_EQ", 2**32 - 1, 38))
    vsock = rule("socket", ERRNO, arg("MASKED_EQ", 2**32 - 1, 40))
    assert "upper-half" not in found(run(profile(masked, vsock, default=ALLOW)))


# -- one file, two readers ---------------------------------------------------------------------------------------------

ADMIN = rule("mount bpf unshare init_module", includes={"caps": ["CAP_SYS_ADMIN"]})


def test_dockers_format_means_more_on_containerd() -> None:
    f = found(run(profile(ADMIN, *SMALL)))
    title = f["containerd-reads-more"]["title"]
    assert f["containerd-reads-more"]["severity"] == "high" and "4 call(s)" in title and "unshare, bpf" in title
    assert f["lets-mounts"]["title"] == "on containerd it lets through mount"
    assert run(profile(ADMIN, *SMALL), "CRI-O")["verdict"] == "ok"
    assert "containerd-reads-more" in found(run(profile(ADMIN, *SMALL), "containerd"))


def test_a_capability_every_container_has_is_no_condition() -> None:
    r = run(profile(rule("chroot", includes={"caps": ["CAP_SYS_CHROOT"]}), *SMALL))
    assert r["verdict"] == "ok"
    r = run(profile(rule("mount", excludes={"caps": ["CAP_KILL"]}), *SMALL), "CRI-O")
    assert r["verdict"] == "ok", "it is left out for a container that has the capability"
    r = run(profile(rule("mount", includes={"arches": ["s390x"]}), *SMALL), "CRI-O")
    assert r["verdict"] == "ok"


def test_the_old_name_field_is_nothing_to_containerd() -> None:
    old = {"name": "unshare", "action": ERRNO}
    r = run(profile(old, default=ALLOW))
    assert "unshare" in found(r)["containerd-reads-more"]["title"]
    assert "unshare" not in found(run(profile(old, default=ALLOW), "CRI-O"))["lets-namespaces"]["title"]


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"defaultAction": "SCMP_ACT_DENY"}, "is no action"),
        ({"architectures": ["X86"]}, "is no architecture"),
        ({"defaultAction": "SCMP_ACT_NOTIFY"}, "cannot be the default"),
        ({"syscalls": {}}, "syscalls is not what the format takes"),
        ({"syscalls": [rule("read", ALLOW, arg("IS", 1))]}, "is no comparison"),
        ({"syscalls": [rule("read", ALLOW, arg("EQ", 1, index=9))]}, "index is out of range"),
        ({"syscalls": [rule("read", ALLOW, arg("EQ", -1))]}, "value is out of range"),
        ({"syscalls": [rule("write", "SCMP_ACT_NOTIFY")]}, "cannot be used for write"),
        ({"syscalls": [{"names": [""], "action": ALLOW}]}, "names an empty call"),
        ({"syscalls": [{"names": ["read"]}]}, "is no action"),
        ({"syscalls": [{"names": "read", "action": ALLOW}]}, "names is not what the format takes"),
    ],
)
def test_a_file_the_runtime_refuses_starts_no_container(change: Obj, why: str) -> None:
    f = found(run({**profile(*SMALL), **change}, "containerd"))
    assert (
        list(f) == ["refused"] and why.lower() in f["refused"]["detail"].lower() and f["refused"]["severity"] == "low"
    )


@pytest.mark.parametrize(
    "text",
    [
        '{"defaultAction": "SCMP_ACT_ALLOW", "defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}',
        '{"DefaultAction": "SCMP_ACT_ALLOW", "defaultAction": "SCMP_ACT_ERRNO"}',
        '{"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": [], "Names": ["bpf"], "action": "SCMP_ACT_LOG"}]}',
    ],
)
def test_a_file_that_reads_differently_in_go_is_open(text: str) -> None:
    r = run(text)
    assert "twice or in another spelling" in open_(r) and seccomp.exit_code(r) != 0


def test_what_is_no_profile_is_open(tmp_path: Path) -> None:
    for o in ([], 7, None, {"kind": "Pod"}):
        r = run(o)
        assert "it is no seccomp profile" in open_(r) and seccomp.exit_code(r) == 5
    (tmp_path / "bad.json").write_text("{")
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 5


def test_an_operators_object_is_read_by_its_spec() -> None:
    o = {"apiVersion": "security-profiles-operator.x-k8s.io/v1beta1", "kind": "SeccompProfile"}
    assert "lets-mounts" in found(run({**o, "spec": profile(rule("mount"), *SMALL)}))
    assert "builds on the profile base" in open_(run({**o, "spec": {**profile(*SMALL), "baseProfileName": "base"}}))


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "docker.json").write_text(json.dumps(profile(ADMIN, *SMALL)))
    (tmp_path / "small.json").write_text(json.dumps(profile(*SMALL)))
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 1
    said = capsys.readouterr().out
    assert "HIGH on containerd it lets through 4 call(s)" in said and "small.json:\n  it lets through nothing" in said
    assert main(["posture", "seccomp", "-f", str(tmp_path / "docker.json"), "--runtime", "cri-o"]) == 0
    assert main(["posture", "seccomp", "-f", str(tmp_path / "small.json"), "--accept", "x"]) == 5
    (tmp_path / "none").mkdir()
    assert main(["posture", "seccomp", "-f", str(tmp_path / "none")]) == 2


# -- held to libseccomp ------------------------------------------------------------------------------------------------


def test_the_default_is_the_one_of_containerd() -> None:
    held = seccomp._default()
    assert {"read", "chroot", "ptrace"} <= held
    assert not held & {"mount", "unshare", "bpf", "io_uring_setup", "keyctl", "socket", "clone", "clone3"}


def _condition(rnd: random.Random) -> Obj:
    op = rnd.choice(sorted(libseccomp._OPS))
    value = rnd.choice([0, 1, 3, 8, 38, 40, NAMESPACES, 2**32 - 1, 2**32, 2**40 + 3])
    return arg(op, value, rnd.choice([0, value, 8]) if op == "MASKED_EQ" else 0, rnd.choice([0, 0, 0, 1, 2]))


@needs_library
@pytest.mark.parametrize("seed", range(4))
def test_the_answer_for_a_call_is_what_libseccomps_filter_gives(seed: int) -> None:
    """The rules are random; what the profile module says of a call is held to the filter runc would load."""
    rnd = random.Random(seed)
    calls = ("clone", "socket", "personality", "mount")
    numbers = [0, 1, 2, 3, 8, 9, 38, 39, 40, 41, 2**32 - 1, 2**32, 2**32 + 38, 2**40 + 3, 2**64 - 1]
    said = 0
    for _ in range(150):
        default = rnd.choice([(ERRNO, None), (ERRNO, 38), (ALLOW, None), (LOG, None)])
        rules = [
            rule(
                " ".join(rnd.sample(calls, 2)),
                rnd.choice([ALLOW, ERRNO, "SCMP_ACT_KILL", LOG]),
                *(_condition(rnd) for _ in range(rnd.choice([0, 1, 1, 1, 2]))),
            )
            for _ in range(rnd.randint(1, 4))
        ]
        program = libseccomp.build(LIB, default, rules)
        if program is None:
            continue
        o = profile(*rules, default=default[0], **({"defaultErrnoRet": default[1]} if default[1] else {}))
        held = seccomp._read(o, "containerd", "amd64")
        assert held is not None
        for name in calls:
            for _ in range(6):
                args = tuple(rnd.choice(numbers) for _ in range(3))
                how, _errno = held.verdict(name, args)
                if how == "unclear":
                    continue
                got = libseccomp.run(program, libseccomp.number(LIB, name), args) & 0xFFFF0000
                truth = {0x7FFF0000: "allow", 0x7FFC0000: "log"}.get(got, "deny")
                assert how == truth, (name, args, o)
                said += 1
    assert said > 1500


@needs_library
def test_dockers_own_file_as_containerd_hands_it_over() -> None:
    """The rules of moby's default.json that decide, in its order: for a capability, then the rest."""
    o = profile(ADMIN, rule("clone clone3", includes={"caps": ["CAP_SYS_ADMIN"]}), CLONE, CLONE3, rule("read"))
    program = libseccomp.build(LIB, (ERRNO, None), o["syscalls"])
    assert program is not None
    for name in ("mount", "bpf", "unshare", "init_module", "clone3"):
        assert libseccomp.run(program, libseccomp.number(LIB, name)) == 0x7FFF0000, name
    assert libseccomp.run(program, libseccomp.number(LIB, "clone"), [0x10000011]) == 0x7FFF0000
    assert libseccomp.run(program, libseccomp.number(LIB, "keyctl")) == 0x50001
