"""`kube-noob posture seccomp` (G643): what a profile lets through, as each runtime reads it."""

from __future__ import annotations

import json
import os
import random
from pathlib import Path
from typing import Any

import pytest

from kube_noob import seccomp
from kube_noob.cli import main
from tests import libseccomp

Obj = dict[str, Any]
ALLOW, ERRNO, LOG = "SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO", "SCMP_ACT_LOG"
NAMESPACES = 0x7E020000
LIB = libseccomp.library()
needs_library = pytest.mark.skipif(
    LIB is None and "GITHUB_ACTIONS" not in os.environ, reason="libseccomp is not on this machine"
)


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
    return seccomp.report([("app.json", o if isinstance(o, str) else json.dumps(o))], accept, runtime)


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
        '{"defaultAction": "SCMP_ACT_ERRNO", "archMap": [{"subArchitectures": [], "SubArchitectures": []}]}',
    ],
)
def test_a_field_written_twice_is_open(text: str) -> None:
    r = run(text)
    assert "more than once" in open_(r) and seccomp.exit_code(r) != 0


@pytest.mark.parametrize("key", ["Syscalls", "SYSCALLS", "\u017fyscalls"])
def test_a_field_in_another_spelling_is_read_as_go_reads_it(key: str) -> None:
    text = json.dumps({"DEFAULTACTION": ERRNO, key: [{"Names": ["mount"], "ACTION": ALLOW}]})
    assert "mount" in found(run(text))["lets-mounts"]["title"]


def test_what_was_accepted_as_open_holds_for_that_file_only() -> None:
    some = profile(rule("mount", ALLOW, arg("EQ", 1), arg("EQ", 2, index=1)), *SMALL)
    ids = [u["acceptAs"] for p in run(some)["profiles"] for u in p["notDetermined"]]
    assert run(some, accept=ids)["verdict"] == "ok"
    more = profile(rule("mount setns", ALLOW, arg("EQ", 1), arg("EQ", 2, index=1)), *SMALL)
    assert seccomp.exit_code(run(more, accept=ids)) == 5


def test_a_file_without_a_profile_in_it() -> None:
    for o in ([], 7, "text"):
        assert list(found(run(json.dumps(o)))) == ["refused"]
    for o in (None, {}, {"kind": "Pod"}):
        assert "off" in found(run(json.dumps(o)))
    for text in ("", "{", "{} {}", '{"x": NaN}', "\ufeff{}"):
        assert "it is not JSON" in open_(run(text)) and seccomp.exit_code(run(text)) == 5


def test_an_operators_object_is_not_what_a_runtime_reads() -> None:
    o = {"apiVersion": "security-profiles-operator.x-k8s.io/v1beta1", "kind": "SeccompProfile", "spec": profile(*SMALL)}
    r = run(o)
    assert "off" in found(r) and "Security Profiles Operator" in notes(r)
    assert "mount" in found(run({**o, **profile(rule("mount"), *SMALL)}))["lets-mounts"]["title"]


# -- what a reviewer got past the first version ------------------------------------------------------------------------


def test_a_traced_call_is_let_through() -> None:
    """The tracer can be the caller's own parent, and then the call runs."""
    r = run(profile(rule("mount", "SCMP_ACT_TRACE"), *SMALL))
    assert "mount" in found(r)["lets-mounts"]["title"] and "trace its own child" in notes(r)
    assert "default-allows" in found(run(profile(default="SCMP_ACT_TRACE")))


def test_a_name_ends_at_a_nul() -> None:
    for name in ("mount\0", "mount\0x", "mount\0 (never used)"):
        o = profile({"names": [name], "action": ALLOW}, *SMALL)
        assert "mount" in found(run(o))["lets-mounts"]["title"]


def test_a_rule_that_is_the_default_is_left_out_as_runc_does() -> None:
    twice = profile(rule("mount", "SCMP_ACT_KILL_THREAD"), rule("mount"), *SMALL, default="SCMP_ACT_KILL")
    assert "mount" in found(run(twice))["lets-mounts"]["title"]
    named = profile(rule("mount", ERRNO, errnoRet=2), rule("mount"), *SMALL, defaultErrno="ENOENT")
    assert "mount" in found(run(named, "CRI-O"))["lets-mounts"]["title"]
    assert "is no error" in found(run(profile(*SMALL, defaultErrno="\u00b2"), "CRI-O"))["refused"]["detail"]


@pytest.mark.parametrize(
    ("one", "id_"),
    [
        (rule("clone", ALLOW, arg("EQ", 0x10020011)), "lets-namespaces"),
        (rule("clone", ALLOW, arg("MASKED_EQ", 0x100, 0x100)), "lets-namespaces"),
        (rule("clone", ALLOW, arg("NE", 0, index=1)), "lets-namespaces"),
        (rule("socket", ALLOW, arg("EQ", 2, index=1)), "lets-sockets"),
        (rule("personality", ALLOW, arg("EQ", 0x40008)), "lets-rare"),
        (rule("mount", ALLOW, arg("GE", 0)), "lets-mounts"),
    ],
)
def test_any_arguments_that_ask_for_it_count(one: Obj, id_: str) -> None:
    assert id_ in found(run(profile(one, CLONE3)))


def test_the_setting_that_only_asks_is_no_setting() -> None:
    fine = [rule("personality", ALLOW, arg("EQ", n)) for n in (0, 8, 0x20000, 0x20008, 2**32 - 1)]
    assert run(profile(*fine, *SMALL))["verdict"] == "ok"


def test_the_calls_of_32_bit_programs_count_where_the_file_opens_them() -> None:
    old = rule("umount stime clock_settime64 vm86 socketcall")
    both = ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86"]
    r = run(profile(old, *SMALL, architectures=both))
    assert {"lets-mounts", "lets-machine", "lets-rare"} == set(found(r)) and "socketcall" in notes(r)
    assert run(profile(old, *SMALL, architectures=both[:1]))["verdict"] == "ok"
    mapped = profile(old, *SMALL, archMap=[{"architecture": both[0], "subArchitectures": both[1:]}])
    assert "lets-mounts" in found(run(mapped, "CRI-O")) and run(mapped, "containerd")["verdict"] == "ok"


def test_a_32_bit_program_gets_any_family_where_socket_is_allowed_for_one() -> None:
    both = ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86"]
    r = run(profile(*SMALL, architectures=both))
    assert r["verdict"] == "ok" and "socket of any family" in notes(r)
    assert "any family" not in notes(run(profile(*SMALL)))
    assert "any family" not in notes(run(profile(rule("socketcall", ERRNO, errnoRet=2), *SMALL, architectures=both)))
    arm = ["SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"]
    r = run(profile(rule("socketcall usr26 get_tls"), *SMALL, architectures=arm))
    assert "any family" not in notes(r) and "no call of" not in notes(r), "Arm has no socketcall, and has the others"


@needs_library
def test_libseccomp_drops_the_family_for_socketcall() -> None:
    assert LIB is not None
    program = libseccomp.build(LIB, (ERRNO, None), FAMILIES, x86=True)
    assert program is not None
    assert libseccomp.run(program, 102, (1, 0), arch=libseccomp.X86) == 0x7FFF0000
    assert libseccomp.run(program, 102, (2, 0), arch=libseccomp.X86) == 0x50001


def test_crio_drops_what_is_not_for_the_container_before_it_looks_for_a_filter() -> None:
    o = {"syscalls": [rule("mount", includes={"caps": ["CAP_SYS_ADMIN"]})]}
    assert "off" in found(run(o, "CRI-O")) and "refused" in found(run(o, "containerd"))
    for nameless in ({"action": ALLOW}, {"names": [], "action": ALLOW}):
        assert "off" in found(run({"syscalls": [nameless]}, "CRI-O"))


def test_an_accepted_finding_is_not_that_of_another_file_with_the_same_name() -> None:
    text = json.dumps(profile(rule("mount"), *SMALL))
    first = seccomp.report([("a/app.json", text)])
    ids = [f["acceptAs"] for f in first["profiles"][0]["findings"]]
    both = seccomp.report([("a/app.json", text), ("b/app.json", text)], ids)
    assert [f["accepted"] for p in both["profiles"] for f in p["findings"]] == [True, False]


def test_only_what_go_folds_is_folded() -> None:
    assert run(json.dumps(profile(*SMALL, **{"\ufb02ags": ["bogus"]})))["verdict"] == "ok"
    assert "refused" in found(run(json.dumps(profile(*SMALL, **{"FLAG\u017f": ["bogus"]}))))


def test_a_file_too_large_for_a_profile_is_open(tmp_path: Path) -> None:
    (tmp_path / "small.json").write_text(json.dumps(profile(*SMALL)))
    with (tmp_path / "huge").open("wb") as f:
        f.truncate(seccomp.MOST_BYTES + 1)
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 5
    r = seccomp.report([("huge", ValueError("it was not read"))])
    assert r["profiles"][0]["notDetermined"][0]["acceptAs"] == "" and "--accept" not in seccomp.text(r)
    for given in ("", "huge:unread@", "huge:unread@59ca23ea1e6f"):
        assert seccomp.exit_code(seccomp.report([("huge", ValueError("it was not read"))], [given])) == 5


def test_two_that_fit_with_different_answers_are_open() -> None:
    held = [rule("mount", "SCMP_ACT_NOTIFY", arg("LT", 2048)), rule("mount", ALLOW, arg("EQ", 5))]
    r = run(profile(*held, *SMALL))
    assert "not seen to hold" in open_(r) and seccomp.exit_code(r) == 5


def test_a_call_newer_than_the_table_counts() -> None:
    assert "open_tree_attr" in found(run(profile(rule("open_tree_attr"), *SMALL)))["lets-mounts"]["title"]


def test_crio_gives_fewer_capabilities() -> None:
    r = run(profile(rule("mount", excludes={"caps": ["CAP_NET_RAW"]}), *SMALL), "CRI-O")
    assert "mount" in found(r)["lets-mounts"]["title"]


def test_nothing_in_a_directory_is_passed_over(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "small.json").write_text(json.dumps(profile(*SMALL)))
    (tmp_path / "sub" / "noname").write_text(json.dumps(profile(default=ALLOW)))
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 1
    assert "noname" in capsys.readouterr().out
    (tmp_path / "sub" / "noname").unlink()
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 0
    (tmp_path / "sub" / "gone").symlink_to(tmp_path / "nowhere")
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 5
    (tmp_path / "sub" / "gone").unlink()
    (tmp_path / "sub" / "raw").write_bytes(b'{"defaultAction": "\xff"}')
    assert main(["posture", "seccomp", "-f", str(tmp_path)]) == 5
    assert main(["posture", "seccomp", "-f", str(tmp_path / "sub" / "raw")]) == 5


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


NUMBERS = [0, 1, 2, 5, 8, 17, 38, 39, 40, 0x100, 0x20000, 0x40000, 0x10000000, 0x10000011, NAMESPACES, 2**32 - 1]


def _condition(rnd: random.Random, index: int) -> Obj:
    op, value = rnd.choice(sorted(libseccomp._OPS)), rnd.choice(NUMBERS)
    return arg(op, value, rnd.choice([0, value, rnd.choice(NUMBERS)]) if op == "MASKED_EQ" else 0, index)


def _passes(answer: int) -> bool:
    return answer & 0xFFFF0000 in (0x7FFF0000, 0x7FFC0000, 0x7FF00000)  # allow, log, and trace with a tracer


@needs_library
@pytest.mark.parametrize("seed", range(6))
def test_what_is_said_of_a_call_is_what_libseccomps_filter_does(seed: int) -> None:
    """Random rules for the calls whose arguments decide. Where the module says a call is refused, the filter runc would
    load refuses it with many arguments of that kind; where it says that it goes through, there are some it lets by."""
    assert LIB is not None
    rnd = random.Random(seed)
    said: dict[str, int] = {}
    asked = [*seccomp._ASKED.items(), ("mount", ("mount", ({},)))]
    for _ in range(250):
        what, (call, cubes) = rnd.choice(asked)
        default = rnd.choice([(ERRNO, None), (ALLOW, None)])
        many = rnd.choice([1, 1, 2, 3])
        rules = [
            rule(
                call,
                rnd.choice([ALLOW, ERRNO, "SCMP_ACT_KILL", LOG, "SCMP_ACT_TRACE"]),
                *(_condition(rnd, 0 if many > 1 else rnd.choice([0, 0, 1])) for _ in range(rnd.choice([1, 2]))),
            )
            for _ in range(many)
        ]
        program = libseccomp.build(LIB, default, rules)
        held = seccomp._read(profile(*rules, default=default[0]), "containerd", "amd64")
        if program is None or held is None:
            continue
        got = seccomp._lets(held, what)
        said[got] = said.get(got, 0) + 1
        nr = libseccomp.number(LIB, call)

        def sample(cube: seccomp._Cube, high: bool) -> list[int]:
            out = []
            for at in range(3):
                mask, low = cube.get(at, (0, 0))
                near = [rnd.getrandbits(64), 0, *(n + rnd.choice([-1, 0, 1]) for n in NUMBERS)]
                number = low | (max(0, rnd.choice(near)) & ~mask)
                out.append(number if high or at not in cube else number & (2**32 - 1))
            return out

        plain = [_passes(libseccomp.run(program, nr, sample(rnd.choice(cubes), False))) for _ in range(25)]
        above = [_passes(libseccomp.run(program, nr, sample(rnd.choice(cubes), True))) for _ in range(25)]
        where = (what, got, default, rules)
        assert not (got == "" and any(plain + above)), where
        assert not (got == "above" and any(plain)), where
        assert not (got == "yes" and what == "mount" and not all(above)), where
        if got in ("yes", "some", "above") and not held.always(call):
            tries = [args for cube in cubes for args in seccomp._tries(held.rules[call], cube)]
            assert any(_passes(libseccomp.run(program, nr, args)) for args in tries), where
    assert said[""] > 30 and said["yes"] > 60, said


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
