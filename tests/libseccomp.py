"""libseccomp as runc drives it, for `tests/test_seccomp.py`: rules go in as runc's `matchCall` adds them (v1.3.4,
libcontainer/seccomp/seccomp_linux.go), and the filter that comes out is run here for any call. Nothing is loaded into
the kernel."""

from __future__ import annotations

import contextlib
import ctypes
import struct
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from typing import Any

X86_64, X86 = 0xC000003E, 0x40000003
_OPS = {"NE": 1, "LT": 2, "LE": 3, "EQ": 4, "GE": 5, "GT": 6, "MASKED_EQ": 7}
_ACTIONS = {"KILL": 0, "KILL_THREAD": 0, "KILL_PROCESS": 0x80000000, "TRAP": 0x30000, "TRACE": 0x7FF00001,
            "LOG": 0x7FFC0000, "ALLOW": 0x7FFF0000, "NOTIFY": 0x7FC00000}  # fmt: skip


class _Compare(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int), ("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]


def library() -> Any:
    """libseccomp, or None on a machine that has none."""
    try:
        lib = ctypes.CDLL("libseccomp.so.2")
    except OSError:
        return None
    lib.seccomp_init.restype, lib.seccomp_init.argtypes = ctypes.c_void_p, [ctypes.c_uint32]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_syscall_resolve_name_arch.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Compare),
    ]  # fmt: skip
    return lib


def action(name: str, errno: int | None) -> int:
    name = name.removeprefix("SCMP_ACT_")
    return 0x50000 | (1 if errno is None else errno) if name == "ERRNO" else _ACTIONS[name]


def number(lib: Any, name: str) -> int:
    found: int = lib.seccomp_syscall_resolve_name_arch(X86_64, name.encode())
    return found


@contextlib.contextmanager
def _context(lib: Any, default: int) -> Iterator[Any]:
    ctx = lib.seccomp_init(default)
    try:
        yield ctx
    finally:
        lib.seccomp_release(ctx)


def build(
    lib: Any, default: tuple[str, int | None], rules: Iterable[dict[str, Any]], x86: bool = False
) -> list[tuple[int, ...]] | None:
    """The filter's instructions, or None when libseccomp refuses a rule. ``rules`` are those of a profile file."""
    with _context(lib, action(*default)) as ctx:
        if x86:
            lib.seccomp_arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            assert lib.seccomp_arch_add(ctx, X86) == 0
        for r in rules:
            act = action(r["action"], r.get("errnoRet"))
            if act == action(*default):
                continue
            args = r.get("args") or []
            conds = [
                _Compare(a["index"], _OPS[a["op"].removeprefix("SCMP_CMP_")], a["value"], a.get("valueTwo", 0))
                for a in args
            ]
            split = len({a["index"] for a in args}) < len(args)
            for name in r["names"]:
                nr = number(lib, name)
                if nr == -1:
                    continue
                for group in [[c] for c in conds] if split else [conds]:
                    held = (_Compare * max(1, len(group)))(*group)
                    if lib.seccomp_rule_add_array(ctx, act, nr, len(group), held):
                        return None
        with tempfile.TemporaryFile() as f:
            if lib.seccomp_export_bpf(ctx, f.fileno()):
                return None
            f.seek(0)
            raw = f.read()
    return [struct.unpack("<HBBI", raw[i : i + 8]) for i in range(0, len(raw), 8)]


def run(program: Sequence[tuple[int, ...]], nr: int, args: Sequence[int] = (), arch: int = X86_64) -> int:
    """What the filter answers for one call: a classic BPF machine, as far as libseccomp uses it."""
    data = struct.pack("<iIQ6Q", nr, arch, 0, *[*args, 0, 0, 0, 0, 0, 0][:6])
    memory = [0] * 16
    acc = at = 0
    while True:
        code, yes, no, k = program[at]
        at += 1
        kind = code & 7
        if kind == 0:  # load
            acc = struct.unpack_from("<I", data, k)[0] if code & 0xE0 == 0x20 else memory[k] if code & 0xE0 else k
        elif kind == 2:  # store
            memory[k] = acc
        elif kind == 4:  # arithmetic: libseccomp only masks
            assert code & 0xF8 == 0x50
            acc &= k
        elif kind == 5:  # jump
            how = code & 0xF0
            fits = {0x00: True, 0x10: acc == k, 0x20: acc > k, 0x30: acc >= k, 0x40: bool(acc & k)}[how]
            at += k if how == 0 else yes if fits else no
        elif kind == 6:  # return
            return k
        else:
            raise AssertionError(f"an instruction libseccomp was not seen to use: {code:#x}")
