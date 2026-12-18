"""The syscalls a sensor recorded per container (G530): what `posture harden` writes a seccomp profile from.

Two records carry a syscall, and they are not the same kind of evidence:

- **Tetragon** `process_tracepoint` with `subsys: raw_syscalls`, `event: sys_enter` and a `syscall_id` argument
  (`{"id": 59, "abi": "x64"}`; the argument type `syscall64` of examples/tracingpolicy/raw_syscalls.yaml, exported
  by pkg/grpc/tracing/tracing.go as `KprobeArgument.syscall_id`, api/v1/tetragon/tetragon.proto `SyscallId`). The
  exporter is protojson without EmitUnpopulated (pkg/encoder/encoder.go), so `id` 0 -- `read` on x64 -- is written
  as no `id` at all: a `syscall_id` with a valid `abi` and no `id` is syscall 0 of that ABI. A `syscall_id` with no
  `abi`, or with an `id` that is not a number, names no call: it is counted per container (`Seen.no_id`), named in
  the plan, and an enforcing profile is refused beside it.
  A policy that hooks sys_enter with no selector records every call of the pods it selects, so it is a *recording*:
  but only the operator knows that their policy has no selector, which is why a recording is taken only from the
  policies named with `--syscall-policy`.
- **Falco** `output_fields."evt.type"`: the one call that matched a rule. Never a recording -- Falco writes an event
  only where a rule matched -- so it can add a name to a recorded container and can never be a profile's basis.

Names and numbers as cilium/tetragon at b99e24ee6f7e313d2e9c1166dc12599b978ffccd (2026-12-11) writes them; the table
and what it was checked against are in seccomp_syscalls.json's `$comment`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from typing import Any

#: The ABIs a profile is written for, as Tetragon names them (pkg/sensors/tracing/syscall_list.go: x64, i386, arm64,
#: arm32), with the seccomp architectures of that node family, native first (opencontainers/runtime-spec
#: config-linux.md, `architectures`). All of the family are listed, in both modes: libseccomp's action for a call
#: under an architecture the filter does not name is SCMP_ACT_KILL (src/db.c: `col->attr.act_badarch =
#: SCMP_ACT_KILL`) and runc only adds the architectures given (libcontainer/seccomp/seccomp_linux.go, `AddArch`), so
#: a log-mode profile naming the native one alone would kill a 32-bit process it promised only to log.
ARCHITECTURES: dict[str, tuple[str, ...]] = {
    "x64": ("SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"),
    "arm64": ("SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"),
}
#: ABIs Tetragon names and no table here covers: a container seen under one gets no profile.
OTHER_ABIS = frozenset({"i386", "arm32"})
#: A syscall's name as the kernel and libseccomp spell one.
NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
#: Containers kept; past it nothing is generated at all (the count is in `Recorded.dropped`).
MAX_CONTAINERS = 50_000
#: Distinct numbers kept per container and ABI: no table has 1,000 calls, so more is not a recording of syscalls.
MAX_IDS = 1024

Key = tuple[str, str, str]  # namespace, pod, container


@cache
def table() -> dict[str, dict[int, str]]:
    """ABI -> number -> name, from the vendored table."""
    from importlib import resources

    from kube_noob import sanitize

    text = resources.files("kube_noob.containment").joinpath("seccomp_syscalls.json").read_text(encoding="utf-8")
    loaded = sanitize.loads_bounded(text)
    return {abi: {int(n): str(name) for n, name in names.items()} for abi, names in loaded["abis"].items()}


@cache
def names(abi: str) -> frozenset[str]:
    return frozenset(table().get(abi, {}).values())


@dataclass
class Seen:
    """What one container was recorded doing."""

    #: ABI -> the syscall numbers recorded under it.
    ids: dict[str, set[int]] = field(default_factory=dict)
    events: int = 0
    first: str = ""
    last: str = ""
    nodes: set[str] = field(default_factory=set)
    #: The policies whose events these are, by name.
    policies: dict[str, int] = field(default_factory=dict)
    #: A number past :data:`MAX_IDS` was let go.
    overflow: bool = False
    #: Records whose `syscall_id` names no call: no `abi`, or an `id` that is not a number.
    no_id: int = 0
    #: Records with no time, or one that is not an instant: they cannot be placed in any window (rt34 H2).
    untimed: int = 0


@dataclass
class Recorded:
    """Every syscall record in a sensor file, by container. Order-free: sets and counts only."""

    #: policy name -> container -> what its raw_syscalls sys_enter events recorded.
    by_policy: dict[str, dict[Key, Seen]] = field(default_factory=dict)
    #: policy name -> `process_tracepoint` events of that policy that are not a readable raw_syscalls sys_enter
    #: record: a policy that writes these is not only a recorder.
    other: dict[str, int] = field(default_factory=dict)
    #: container -> the `evt.type` values Falco's events about it carry; container "" when Falco names none, which
    #: adds to no container and takes that pod's seccomp profiles away (rt34 M1).
    falco: dict[Key, set[str]] = field(default_factory=dict)
    #: Records let go past :data:`MAX_CONTAINERS`.
    dropped: int = 0

    def add(self, found: Call) -> None:
        if found.policy and not found.readable:
            self.other[found.policy] = self.other.get(found.policy, 0) + 1
            return
        per = self.by_policy.setdefault(found.policy, {})
        seen = per.get(found.key)
        if seen is None:
            if sum(len(p) for p in self.by_policy.values()) >= MAX_CONTAINERS:
                self.dropped += 1
                return
            seen = per[found.key] = Seen()
        if found.number < 0:
            seen.no_id += 1
        else:
            held = seen.ids.setdefault(found.abi, set())
            if found.number in held or len(held) < MAX_IDS:
                held.add(found.number)
            else:
                seen.overflow = True
        seen.events += 1
        if instant(found.at) is None:
            seen.untimed += 1
        else:
            # Compared as instants: Tetragon writes nanoseconds and any zone, which do not sort as text.
            if not seen.first or earlier(found.at, seen.first):
                seen.first = found.at
            if not seen.last or earlier(seen.last, found.at):
                seen.last = found.at
        if found.node:
            seen.nodes.add(found.node)
        seen.policies[found.policy] = seen.policies.get(found.policy, 0) + 1

    def add_falco(self, key: Key, kind: str) -> None:
        held = self.falco.get(key)
        if held is None:
            if len(self.falco) >= MAX_CONTAINERS:
                self.dropped += 1
                return
            held = self.falco[key] = set()
        if len(held) < MAX_IDS:
            held.add(kind)


@dataclass(frozen=True)
class Call:
    """One `process_tracepoint` event, as far as a recording goes."""

    policy: str
    key: Key
    abi: str
    number: int
    at: str
    node: str
    #: False: a tracepoint event that is not a raw_syscalls sys_enter record with one readable `syscall_id`.
    readable: bool = True


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def instant(text: str) -> datetime | None:
    """An RFC 3339 time with a zone as an instant, or None."""
    from kube_noob.containment import processes

    found = processes._instant(text) if text else None
    return found if found is not None and found.tzinfo is not None else None


def earlier(a: str, b: str) -> bool:
    ia, ib = instant(a), instant(b)
    return ia is not None and ib is not None and ia < ib


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def of_tetragon(body: dict[str, Any], k8s: Any) -> Call | None:
    """The syscall a Tetragon `process_tracepoint` event records, a :class:`Call` that is not ``readable`` for any
    other tracepoint event, None for an event of another kind. ``k8s`` checks a namespace or pod name (sensors')."""
    event = body.get("process_tracepoint")
    if not isinstance(event, dict):
        return None
    policy = _text(event.get("policy_name")).strip()  # as the sensor reader names the alert
    process = _obj(event.get("process"))
    pod = _obj(process.get("pod"))
    container = _obj(pod.get("container"))
    key = (k8s(pod.get("namespace")), k8s(pod.get("name")), _text(container.get("name")))
    at, node = _text(body.get("time")), _text(body.get("node_name"))
    unread = Call(policy, key, "", -1, at, node, readable=False)
    if event.get("subsys") != "raw_syscalls" or event.get("event") != "sys_enter":
        return unread
    args = event.get("args")
    ids = [a["syscall_id"] for a in args if isinstance(a, dict) and "syscall_id" in a] if isinstance(args, list) else []
    if len(ids) != 1 or not isinstance(ids[0], dict):
        return unread
    abi = ids[0].get("abi")
    # proto3 JSON leaves out a field that holds its zero value unless the encoder is told to emit it
    # (protobuf.dev/programming-guides/json: "the field will be omitted by default"; Tetragon's exporter sets only
    # UseProtoNames, pkg/encoder/encoder.go), and `SyscallId.id` is a uint32 (api/v1/tetragon/tetragon.proto,
    # `message SyscallId { uint32 id = 1; string abi = 2; }`). So a `syscall_id` with a valid `abi` and no `id` IS
    # syscall 0 of that ABI -- `read` on x64, `io_setup` on arm64 -- and not a damaged record: a line cut short does
    # not parse as JSON at all, and is counted as unread. The same rule leaves out an empty `abi`, which Tetragon
    # never writes for a call it could name: that record, and one whose `id` is not a number, name no call.
    number = ids[0].get("id", 0)
    if not isinstance(abi, str) or not abi or isinstance(number, bool) or not isinstance(number, int) or number < 0:
        return Call(policy, key, "", -1, at, node)  # counted and named (Seen.no_id), never guessed
    return Call(policy, key, abi, number, at, node)


def of_falco(body: dict[str, Any], k8s: Any) -> tuple[Key, str] | None:
    """(container, `evt.type`) of a Falco event that names a pod and a call; None for anything else."""
    fields = body.get("output_fields")
    if not isinstance(body.get("rule"), str) or not isinstance(fields, dict):
        return None
    kind = _text(fields.get("evt.type")).strip().lower()
    ns, pod = k8s(fields.get("k8s.ns.name")), k8s(fields.get("k8s.pod.name"))
    if not (kind and ns and pod):
        return None
    return (ns, pod, _text(fields.get("container.name"))), kind
